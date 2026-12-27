"""Malory mGBA guest RAM adapter.

A versioned localhost mGBA Lua bridge supplies GBA RAM in 16-KiB reads, with bus/domain probes.
The bundled Go helper reuses Kayon's scanner.Scanner for first exact scans,
and does native comparisons for fuzzy/refinement scans. No Python byte loops.
"""
from __future__ import annotations
import array
import malory_autoscan as autoscan
from malory_scan_history import ScanHistory
from contextlib import contextmanager
import os
import socket
import struct
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

HOST, PORT = '127.0.0.1', 47777
MEMORY = {'wram': (0x02000000, 0x40000), 'iwram': (0x03000000, 0x8000)}
RAM_SIZE = sum(n for _, n in MEMORY.values())
READ_CHUNK = 16384
MAX_ROWS = 12
HELPER = Path(__file__).resolve().parent / 'bin' / 'mgba-fastscan'

class BridgeError(Exception):
    pass

class Bridge:
    def __init__(self):
        self.sock = None
        self.pending = b''

    def __enter__(self):
        try:
            self.sock = socket.create_connection((HOST,PORT),timeout=3.0)
            self.sock.settimeout(8.0)
        except OSError as exc:
            raise BridgeError('mGBA not connected. Load v0.5.2 Lua script in standalone mGBA Scripting.') from exc
        return self

    def __exit__(self,*_):
        if self.sock:
            self.sock.close()

    def _line(self):
        while b'\n' not in self.pending:
            chunk=self.sock.recv(65536)
            if not chunk: raise BridgeError('mGBA bridge disconnected')
            self.pending += chunk
            if len(self.pending)>65536: raise BridgeError('Invalid mGBA reply')
        line,self.pending=self.pending.split(b'\n',1)
        return line.decode('ascii','replace')

    def cmd(self,command,n=0):
        self.sock.sendall((command+'\n').encode('ascii'))
        head=self._line()
        if head.startswith('ERR '): raise BridgeError(head[4:200])
        if n:
            if head!=f'DATA {n}': raise BridgeError('Invalid GBA RAM reply: '+head[:60])
            while len(self.pending)<n:
                chunk=self.sock.recv(min(65536,n-len(self.pending)))
                if not chunk: raise BridgeError('Truncated GBA RAM snapshot')
                self.pending += chunk
            packet,self.pending=self.pending[:n],self.pending[n:]
            return packet
        return head

    def identity(self):
        try:
            version=self.cmd('VERSION')
        except BridgeError as exc:
            raise BridgeError('Old mGBA Lua bridge detected. Unload it and load the v0.5.2 bridge.') from exc
        if version!='MALORY 3':
            raise BridgeError('Old mGBA bridge detected. Reload the v0.5.1 Lua script.')
        msg=self.cmd('PING')
        parts=msg.split(' ',2)
        if len(parts)!=3 or parts[0]!='GBA' or not parts[1].isalnum():
            raise BridgeError('mGBA is not running a GBA game')
        return tuple(parts[1:])

    def probe(self):
        # The values are read back-to-back inside the emulator; the game may
        # advance between requests, but bus/domain reads should agree each time.
        checked=0
        for bank in MEMORY:
            for offset in (0, 0x123, 0x1000):
                line=self.cmd(f'PROBE {bank} {offset}')
                parts=line.split()
                if len(parts)!=3 or parts[0]!='PROBE':
                    raise BridgeError('Invalid RAM probe response: '+line[:80])
                try: domain,bus=map(int,parts[1:])
                except ValueError as exc: raise BridgeError('Malformed probe values') from exc
                if not (0<=domain<=255 and 0<=bus<=255) or domain!=bus:
                    raise BridgeError(f'mGBA guest RAM mapping mismatch: {bank}+0x{offset:X} ({domain} != {bus})')
                checked += 1
        return checked

    def snapshot(self):
        result=[]
        for bank,(_,size) in MEMORY.items():
            data=bytearray()
            for offset in range(0,size,READ_CHUNK):
                count=min(READ_CHUNK,size-offset)
                data.extend(self.cmd(f'READ {bank} {offset} {count}',count))
            if len(data)!=size: raise BridgeError('Incomplete '+bank+' RAM snapshot')
            result.append(bytes(data))
        return b''.join(result)

    def write(self,address,bits,value):
        bank,offset=from_address(address,bits//8)
        answer=self.cmd(f'WRITE {bank} {offset} {bits} {value}')
        if answer!=f'OK {value}': raise BridgeError('mGBA did not verify edited value')



from malory_mgba_direct import DirectBridge, DirectUnavailable, running_mgba, running_mgba_details
from malory_vbam import VbamBridge, running_vbam, running_vbam_details

@contextmanager
def open_memory(selected=None):
    native=DirectBridge(selected)
    try:
        native.__enter__()
    except (DirectUnavailable, OSError) as native_error:
        if selected is not None:
            raise BridgeError(f'Selected native mGBA unavailable: {native_error}') from native_error
        try:
            with Bridge() as script:
                script.identity()
                yield script
        except (BridgeError, OSError) as script_error:
            raise BridgeError(f'Native mGBA unavailable: {native_error}. Lua fallback: {script_error}') from native_error
    else:
        try:
            yield native
        finally:
            native.__exit__(None,None,None)


def from_address(address,width):
    for name,(base,size) in MEMORY.items():
        if base<=address and address+width<=base+size and (address-base)%width==0:
            return name,address-base
    raise ValueError('Address must be aligned GBA EWRAM/IWRAM')

def parse_int(v):
    if isinstance(v,bool): raise ValueError('Enter an unsigned integer')
    text=str(v).strip()
    try: return int(text,16) if text.lower().startswith('0x') else int(text,10)
    except (ValueError,TypeError): raise ValueError('Enter a decimal integer or 0x hex')

def scan_native(action,bits,mode,value,current,previous,candidates):
    """Send fixed-size snapshots and packed indexes to Kayon's Go scan adapter."""
    if len(current)!=RAM_SIZE: raise BridgeError('Invalid guest RAM snapshot size')
    before=previous or b''
    indexes=candidates.tobytes() if candidates is not None else b''
    header=struct.pack('<III',len(current),len(before),len(indexes))
    operation=('first-' if action=='first' else 'next-')+mode
    try:
        reply=subprocess.run([str(HELPER),operation,str(bits),str(value or 0)],
              input=header+current+before+indexes,capture_output=True,timeout=12,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise BridgeError('Native mGBA scanner unavailable: '+str(exc)) from exc
    if reply.returncode:
        raise BridgeError('Native mGBA scan failed: '+reply.stderr.decode('utf-8','replace')[:180])
    data=reply.stdout
    if len(data)<4: raise BridgeError('Native scan response truncated')
    total=struct.unpack_from('<I',data)[0]
    if total>RAM_SIZE or len(data)!=4+total*4:
        raise BridgeError('Native scan response invalid')
    positions=array.array('I')
    positions.frombytes(data[4:])
    if struct.pack('=I',1)!=struct.pack('<I',1): positions.byteswap()
    return positions

@dataclass
class Session:
    identity:tuple[str,str]|None=None
    width:int=1
    candidates:array.array|autoscan.MultiWidthMask|None=None
    previous:bytes|None=None
    round:int=0
    xor_value:int|None=None
    xor_keys:dict[int,int]|None=None
    scan_mode:str='exact'
    auto:bool=False

class MGBA(ScanHistory):
    def __init__(self, emulator="mgba"):
        if emulator not in ("mgba", "vbam"):
            raise ValueError("Unsupported emulator")
        self.emulator = emulator
        self.session=Session()
        self.lock=threading.RLock()
        self.selected_mgba=None
        self._peek_cache={}

    def _reset(self): self.session=Session()

    def _scan_auto(self,bridge,identity,action,args):
        ses=self.session
        mode=str(args.get('mode','exact'))
        if mode not in (autoscan.FIRST_MODES if action=='first' else autoscan.NEXT_MODES):
            raise ValueError('Auto supports Exact or Unknown with normal comparison rules')
        value=0
        if mode=='exact':
            value=parse_int(args.get('value',''))
            if not 0<=value<1<<32: raise ValueError('Value outside unsigned 32-bit range')
        snapshot=bridge.snapshot()
        if action=='next':
            if ses.candidates is None or ses.identity!=identity: raise ValueError('Run a first scan before refining')
            if not ses.auto: raise ValueError('Value type changed. Reset first.')
            keys=autoscan.refine(ses.candidates,ses.previous,snapshot,mode,value)
            round_no,scan_mode=ses.round+1,ses.scan_mode
        elif mode == 'unknown':
            keys = autoscan.MultiWidthMask(len(snapshot))
            round_no, scan_mode = 1, 'unknown'
        else:
            keys=autoscan.first(lambda w: scan_native('first',w*8,'exact',value,snapshot,None,None),value)
            round_no,scan_mode=1,'exact'
        self.session=Session(identity,1,keys,snapshot,round_no,None,None,scan_mode,True)
        result=self._rows(snapshot)
        result['diagnostics']='Auto: 8, 16 and 32-bit'
        if not len(keys):
            result['hint']=('No raw match at 8, 16 or 32-bit. The game may store the value scaled or encoded; '
                            'try Unknown and Decreased/Increased while the value changes.')
        return result

    def _peek_game(self, pid, started=None):
        """Read-only cartridge title for a LISTED process (ROM header only; nothing is bound or attached).

        The ROM address is remembered, so later listings only re-read 192 header bytes (a new game in the
        same emulator process is noticed); a full RAM/ROM search happens only when no address is known."""
        import time
        from malory_mgba_direct import maps_for, read_process
        from malory_mgba_rom import locate_native_ram, rom_game_info
        cached=self._peek_cache.get(pid)
        def header(rom):
            info=rom_game_info(read_process(pid, rom, 0xC0))
            return {'name':info['name'],'product_code':info['product_code'],'source':self.emulator} if info else None
        if cached and cached[0]==started and cached[1] is not None:
            try:
                game=header(cached[1])
                if game: return game
            except Exception:
                pass
        elif cached and cached[0]==started and time.monotonic()-cached[2]<5:
            return None
        rom=None; game=None
        try:
            if self.emulator=='vbam':
                from malory_vbam import locate_vbam_ram
                rom=locate_vbam_ram(pid, maps_for(pid)).rom
            else:
                rom=locate_native_ram(pid, maps_for(pid), read_process).rom_base
            game=header(rom) if rom is not None else None
        except Exception:
            game=None
        self._peek_cache[pid]=(started, rom if game else None, time.monotonic())
        return game

    def _rows(self,memory,page=1):
        ses=self.session
        positions=ses.candidates if ses.candidates is not None else []
        if ses.xor_value is not None and not ses.xor_keys and ses.round == 1:
            return {'count':0,'page':1,'pages':1,'rows':[], 'round':1,
                    'bits':ses.width*8,'game':ses.identity[1] if ses.identity else '',
                    'mode':ses.scan_mode, 'awaiting':True,
                    'hint':'XOR snapshot saved. Change the in-game value, then Next scan.'}
        total=len(positions)
        maxpage=max(1,(total+MAX_ROWS-1)//MAX_ROWS)
        page=min(max(1,page),maxpage)
        rows=[]
        for index in positions[(page-1)*MAX_ROWS:page*MAX_ROWS]:
            width=ses.width
            if ses.auto: index,width=autoscan.unpack(int(index))
            if index < MEMORY['wram'][1]:
                addr=MEMORY['wram'][0]+index
            else:
                addr=MEMORY['iwram'][0]+index-MEMORY['wram'][1]
            raw=int.from_bytes(memory[index:index+width],'little')
            row={'address':f'0x{addr:08X}', 'value':raw}
            if ses.auto: row['bits']=width*8
            if ses.xor_keys is not None and index in ses.xor_keys:
                row['value']=raw ^ ses.xor_keys[index]
                row['rawValue']=raw
            rows.append(row)
        return {'count':total,'page':page,'pages':maxpage,'rows':rows,
                'round':ses.round,'bits':0 if ses.auto else ses.width*8, 'mode':ses.scan_mode,
                'game':ses.identity[1] if ses.identity else ''}

    def _diagnostics(self,bridge,memory,include_native=True):
        if len(memory)!=RAM_SIZE: raise BridgeError('Incomplete guest RAM; no scan attempted')
        validated=bridge.probe()
        ew=memory[:MEMORY['wram'][1]]
        iw=memory[MEMORY['wram'][1]:]
        counts=[sum(b!=0 for b in ew),sum(b!=0 for b in iw)]
        native='not checked'
        if include_native:
            # Find a real 32-bit value in the current snapshot, then confirm
            # it appears in the native scanner results at that same offset.
            offset=next((i for i in range(0,len(memory)-3,4)
                if i!=MEMORY['wram'][1]-4 and any(memory[i:i+4])),0)
            value=int.from_bytes(memory[offset:offset+4],'little')
            matches=scan_native('first',32,'exact',value,memory,None,None)
            if offset not in matches:
                raise BridgeError('Native self-test failed: a known RAM value was not found')
            native='passed'
        method='host RAM probes' if hasattr(bridge,'transport') else 'bus/domain probes'
        return (f'RAM 288 KiB; nonzero EWRAM {counts[0]}, IWRAM {counts[1]}; '
                f'{method} {validated}/6; native self-test {native}')

    def _perform(self,action,args):
        with self.lock:
            if action=='reset':
                self._reset()
                return {'count':0,'rows':[],'round':0,'page':1,'pages':1}
            if action=='processes':
                available=running_vbam_details() if self.emulator == "vbam" else running_mgba_details()
                return {'processes':[{'pid': p['pid'], 'name':p['name'],
                                      'game': self._peek_game(p['pid'], p.get('start'))} for p in available],
                        'selected': self.selected_mgba[0] if self.selected_mgba else 0}
            if action=='select-process':
                pid=int(args.get('pid',0))
                if pid < 0: raise ValueError('Invalid emulator PID')
                if pid:
                    matches=[entry for entry in (running_vbam() if self.emulator == "vbam" else running_mgba()) if entry[0]==pid]
                    if not matches:
                        raise BridgeError('Selected mGBA process is no longer running. Refresh.')
                    selected=matches[0]
                else:
                    selected=None
                if selected != self.selected_mgba:
                    self.selected_mgba=selected
                    self._reset() # snapshots from an earlier emulator cannot be reused
                return {'selected':pid,'count':0,'rows':[],'round':0,'page':1,'pages':1}
            with (VbamBridge(self.selected_mgba) if self.emulator == "vbam" else open_memory(self.selected_mgba)) as bridge:
                identity=bridge.identity()
                if action=='poke':   # 0.9.4-alpha.73: the value keeper (Freeze / saved values), no scan needed
                    bridge.write(int(str(args['address']),0),int(args['bits']),int(args['value']))
                    return {'written':True,'game':identity[1],'code':identity[0]}
                if self.session.identity and self.session.identity!=identity:
                    self._reset()
                    if action not in ('status','first'):
                        raise BridgeError('GBA game changed. Start a new scan.')
                if action=='status':
                    info=bridge.game_info() if hasattr(bridge,'game_info') else None
                    return {'connected':True,'game':identity[1], 'code':identity[0], 'transport':getattr(bridge,'transport','Lua bridge'),
                            'rom_title':info['name'] if info else None,
                            'rom_code':info['product_code'] if info else None,
                            'rom_version':info.get('version') if info else None,
                            'count':len(self.session.candidates) if self.session.candidates is not None else 0,
                            'round':self.session.round,
                            'mode':self.session.scan_mode,
                            'bits':self.session.width*8}
                if action=='edit':
                    if self.session.identity!=identity: raise BridgeError('Start a scan before editing')
                    addr=parse_int(args['address'])
                    bits=int(args.get('bits',self.session.width*8))
                    if bits!=self.session.width*8 and not (self.session.auto and bits in (8,16,32)): raise ValueError('Value type changed. Start a new scan.')
                    value=parse_int(args['value'])
                    if not 0<=value<1<<bits: raise ValueError(f'Value outside unsigned {bits}-bit range')
                    if self.session.xor_value is not None:
                        name,off=from_address(addr,bits//8)
                        index=off if name=='wram' else MEMORY['wram'][1]+off
                        if not self.session.xor_keys or index not in self.session.xor_keys:
                            raise ValueError('Select a verified XOR candidate first')
                        encoded=value ^ self.session.xor_keys[index]
                        bridge.write(addr,bits,encoded)
                        # The guest read-back is performed by bridge.write; update the
                        # scan reference only after the successful verified write.
                        self.session.previous=bridge.snapshot()
                        self.session.xor_value=value
                    else:
                        bridge.write(addr,bits,value)
                    return {'address':f'0x{addr:08X}','value':value,'verified':True}
                if action=='diagnose':
                    snapshot=bridge.snapshot()
                    return {'diagnostics':self._diagnostics(bridge,snapshot)}
                if action=='page':
                    if self.session.identity!=identity or self.session.candidates is None:
                        raise BridgeError('Start a new scan first')
                    return self._rows(bridge.snapshot(),int(args.get('page',1)))
                if action=='undo':
                    if self.session.identity!=identity: raise BridgeError('Start a new scan first')
                    self._undo_session()
                    return {**self._rows(bridge.snapshot()),'undo_depth':self.undo_depth()}
                if action not in ('first','next'): raise ValueError('Unknown mGBA operation')
                bits=int(args.get('bits',8))
                if bits==autoscan.AUTO_BITS: return self._scan_auto(bridge,identity,action,args)
                if bits not in (8,16,32): raise ValueError('Use 8, 16 or 32 bits')
                width=bits//8
                mode=str(args.get('mode','exact'))
                valid=('exact','unknown','xor','xor-money') if action=='first' else ('exact','changed','unchanged','increased','decreased','xor','xor-money')
                if mode not in valid: raise ValueError('Unsupported scan mode')
                value=0
                if mode in ('exact','xor','xor-money'):
                    value=parse_int(args.get('value',''))
                    if not 0<=value<1<<bits: raise ValueError(f'Value outside unsigned {bits}-bit range')
                if action=='next' and (self.session.candidates is None or self.session.identity!=identity):
                    raise ValueError('Run a first scan before refining')
                if action=='next' and (width!=self.session.width or self.session.auto): raise ValueError('Value type changed. Reset first.')
                if mode in ('xor','xor-money'):
                    if mode=='xor-money' and bits!=32: raise ValueError('XOR money requires 32-bit unsigned')
                    if action=='next':
                        if self.session.xor_value is None or mode!=self.session.scan_mode: raise ValueError('Start with a matching First: XOR scan')
                        if value==self.session.xor_value: raise ValueError('Change money in-game before Next scan' if mode=='xor-money' else 'Change the in-game value before Next scan')
                elif action=='next' and self.session.xor_value is not None:
                    raise ValueError('XOR session: select the same XOR mode or Reset')
                snapshot=bridge.snapshot()
                diagnostics=self._diagnostics(bridge,snapshot,include_native=(action=='first')) if action=='first' else 'RAM snapshot 288 KiB'
                if mode in ('xor','xor-money') and action=='first':
                    positions=scan_native('first',bits,'unknown',0,snapshot,None,None)
                    self.session=Session(identity,width,positions,snapshot,1,value,{},mode)
                    return {'count':0,'page':1,'pages':1,'rows':[], 'round':1,
                            'bits':bits,'game':identity[1], 'mode':mode,'awaiting':True,
                            'hint':'XOR snapshot saved. Change the in-game value, enter the new amount, then Next scan.',
                            'diagnostics':diagnostics}
                if mode in ('xor','xor-money'):
                    prior_session=self.session
                    delta=self.session.xor_value ^ value
                    possible=scan_native('next',bits,'xor',delta,snapshot,
                                          self.session.previous,self.session.candidates)
                    keys={}
                    for pos in possible:
                        pos=int(pos)
                        prior=int.from_bytes(self.session.previous[pos:pos+width],'little')
                        key=prior ^ self.session.xor_value
                        if self.session.xor_keys and self.session.xor_keys.get(pos)!=key:
                            continue
                        keys[pos]=key
                    import array
                    positions=array.array('I',keys.keys())
                    xor_miss=None
                    if (not positions and prior_session.round>=2 and
                            prior_session.candidates is not None and len(prior_session.candidates)):
                        # The first XOR refinement can return incidental matches.
                        # When all previously verified addresses disappear, show
                        # what changed *at those addresses* without pretending
                        # a newly inferred key is proof of a real game value.
                        samples=[]
                        for index in prior_session.candidates[:8]:
                            index=int(index)
                            old_raw=int.from_bytes(prior_session.previous[index:index+width],'little')
                            new_raw=int.from_bytes(snapshot[index:index+width],'little')
                            old_key=prior_session.xor_keys.get(index) if prior_session.xor_keys else None
                            address=(MEMORY['wram'][0]+index if index<MEMORY['wram'][1]
                                     else MEMORY['iwram'][0]+index-MEMORY['wram'][1])
                            samples.append({'address':f'0x{address:08X}',
                                'previous_raw':f'0x{old_raw:0{bits//4}X}',
                                'current_raw':f'0x{new_raw:0{bits//4}X}',
                                'raw_changed':old_raw!=new_raw,
                                'decoded_with_prior_key':new_raw^old_key if old_key is not None else None})
                        xor_miss={'previous_hits':len(prior_session.candidates),
                            'expected_delta':f'0x{delta:X}', 'sampled':samples}
                    self.session=Session(identity,width,positions,snapshot,self.session.round+1,value,keys,mode)
                else:
                    positions=scan_native(action,bits,mode,value,snapshot,
                           self.session.previous if action=='next' else None,
                           self.session.candidates if action=='next' else None)
                    self.session=Session(identity,width,positions,snapshot,
                              1 if action=='first' else self.session.round+1,
                              None,None,mode if action=='first' else self.session.scan_mode)
                result=self._rows(snapshot)
                result['diagnostics']=diagnostics
                if mode in ('xor','xor-money') and not positions:
                    if xor_miss:
                        total=xor_miss['previous_hits']
                        sampled=xor_miss['sampled']
                        changed=sum(row['raw_changed'] for row in sampled)
                        result['xor_diagnostics']=xor_miss
                        result['hint']=(f'XOR 0 matches from {total} prior hit(s). '
                            f'{changed}/{len(sampled)} sampled raw values changed; '
                            f'expected XOR delta {xor_miss["expected_delta"]}. '
                            'Those addresses did not keep the same XOR key. '
                            'They may be incidental matches, relocated data or a changing key.')
                    else:
                        result['hint']='No XOR candidates. Confirm the width and amounts, test RAM, and avoid savestate/load or key changes between scans.'
                if mode=='exact' and not positions:
                    result['hint']='No raw matches in EWRAM/IWRAM at any byte offset. Try Unknown, another width or a value stored in encoded form.'
                return result

    def request(self,action,args):
        try:
            return {'ok':True,'result':self._perform(action,args if isinstance(args,dict) else {})}
        except (BridgeError,ValueError,KeyError,TypeError,OSError,socket.timeout,DirectUnavailable) as exc:
            return {'ok':False,'error':str(exc)}
