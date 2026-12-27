import unittest
from types import SimpleNamespace
from malory_target_core import TargetRegistry, SPECS
from malory_melonds import MelonDS, Session, MAX_ROWS
from malory_pc_scan import PcScan
from malory_native_adapter import NativeAdapter


class LiveResults(unittest.IsolatedAsyncioTestCase):
    async def test_routes(self):
        for spec in SPECS:
            key = spec.key
            with self.subTest(key=key):
                reg = TargetRegistry(start_probe=lambda pid: '99')
                calls = []
                async def backend(action, args):
                    calls.append((action, args))
                    rows = [{'address': '0x10', 'value': '13'}]
                    data = {'rows': rows, 'page': 2, 'count': 15}
                    if key == 'eden':
                        data = {'scan_live_values': rows, 'scan_matches': [], 'scan_page': 2, 'scan_count': 15}
                    return {'ok': True, 'result': data}
                reg.register(key, scan=backend)
                reg._sessions[key] = dict(pid=33, token='active', starttime='99', context={'appid': 41})
                async def preview(token):
                    return await reg.call(key, 'scan', 'live', {'page': 2}, token=token, unified=True)
                self.assertFalse((await preview('expired'))['ok'])
                self.assertEqual(calls, [])
                result = (await preview('active'))['result']
                self.assertEqual(result['rows'][0]['value'], '13')
                self.assertEqual(result['page'], 2)
                self.assertEqual(calls[0][0], {'eden':'numeric-live','native':'status'}.get(key,'page'))
                if key == 'native':
                    self.assertEqual(calls[0][1]['appid'], 41)

    async def test_classic_pc(self):
        async def request(action, args):
            return {'ok': True, 'result': {'pid':33, 'starttime':'99'}}
        memscan = SimpleNamespace(refresh_values=lambda: {'Count':1, 'List':[['ABC','22']]})
        adapter = NativeAdapter(memscan, request, lambda pid: True, lambda pid:'99')
        adapter.identity = dict(pid=33, starttime='99', appid=42)
        response = await adapter.request('status', {'appid':42})
        self.assertEqual(response['result']['rows'],[{'address':'0xABC','value':'22'}])

    def test_sparse_reads_are_page_local(self):
        ds = MelonDS()
        ds.session = Session(width=2, candidates=list(range(0,2*(MAX_ROWS+1),2)), previous=b'baseline', round=4)
        calls = []
        def read(pid, host, size):
            calls.append((pid,host,size))
            return b'\xAB\x00'
        inst = SimpleNamespace(pid=33, host_address=lambda i: 4096+i, index_to_address=lambda i: i)
        result = ds._preview_page(inst, SimpleNamespace(read_fn=read), {'page':2,'live':True})
        self.assertEqual(calls, [(33,4096+MAX_ROWS*2,2)])
        self.assertEqual(result['rows'][0]['value'], 171)
        self.assertEqual(ds.session.previous, b'baseline')
        self.assertEqual(ds.session.round, 4)
        with self.assertRaises(OSError):
            ds._preview_page(inst, SimpleNamespace(read_fn=lambda *a:b''), {'live':True})

    def test_xor_tracks_live_value(self):
        def page(handle, start, take, offsets, old, cur, widths):
            offsets[0], old[0], cur[0], widths[0] = 4, 7 ^ 123, 25 ^ 123, 4
            return 1
        pc = PcScan.__new__(PcScan)
        pc.lib = SimpleNamespace(az_scan_count=lambda handle:1, az_scan_page_w=page)
        pc.scans, pc.address_base, pc.type = [(4096,512,1)], None, 3
        pc.mode, pc.count, pc.round, pc.history = 'xor', 1, 2, []
        pc.xor_last, pc._xor_keys = 7, {}
        row = pc.page(1)['rows'][0]
        self.assertEqual(int(row['value']), 25)
        self.assertEqual(pc._xor_keys[4100], 123)
        self.assertEqual(pc.xor_last, 7)

        from malory_azahar import AzaharService
        az = AzaharService.__new__(AzaharService)
        az._scan_info = dict(type=3, count=1, mode='xor', xor_last=7, round=2, scope='all')
        az._scan = 1
        az._freezes = {}
        az._vaddr = lambda offset, target: 0x8000000 + offset
        az.native = lambda: SimpleNamespace(lib=pc.lib)
        row = az._page_payload({}, 1)['rows'][0]
        self.assertEqual(int(row['value']), 25)
        self.assertEqual(az._scan_info['live_keys'][4], 123)
