# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic memfd only; Python's mmap.find oracle includes scanning all bytes;
   Go timing includes process launch, JSON, actual read and scanner.
   No game, cross-process read, or old binary execution."""
import ctypes, json, mmap, os, random, statistics, struct, subprocess, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MIB=1<<20
SIZE=64*MIB
VAL=0xF1A12B3C
CAP=40000
positions=[0x1000,0x123450,0x3240000]
needle=VAL.to_bytes(4,'little')
def oracle(mem):
    hits=[]
    p=mem.find(needle)
    while p>=0:
        if p%4==0:
            hits.append(p)
            if len(hits)==CAP:break
        p=mem.find(needle,p+1)
    return hits
rows=[]
for shape in ('sparse','allocated','dense-hit-cap'):
    samples=[('go' if i%2==0 else 'oracle') for i in range(18)]
    random.Random(333).shuffle(samples)
    for e in samples:
        # New memfd every trial: mmap reads of a tmpfs hole can allocate pages.
        # Never let oracle page faults convert the next sparse trial to dense.
        fd=os.memfd_create('HostMemory');os.ftruncate(fd,SIZE);mem=mmap.mmap(fd,SIZE)
        if shape=='allocated':mem[:]=b'\xff'*SIZE
        if shape=='dense-hit-cap':mem[:]=needle*(SIZE//4)
        else:
            for i in positions:mem[i:i+4]=needle
        r=os.open('/proc/self/fd/'+str(fd),os.O_RDONLY)
        try:
            expected=list(range(0,CAP*4,4)) if shape=='dense-hit-cap' else positions
            q=dict(pid=os.getpid(),backing=ctypes.addressof(ctypes.c_char.from_buffer(mem)),offset=0,length=SIZE,width=4,value=VAL,capacity=CAP,fd=r)
            if e=='go':
                t=time.perf_counter();p=subprocess.run([str(ROOT/'eden-memscan')],input=json.dumps(q),text=True,capture_output=True,pass_fds=(r,),check=True);res=json.loads(p.stdout);ms=(time.perf_counter()-t)*1000
                assert not res.get('error') and res['processed']==SIZE and res['failures']==0 and res['read_bytes']+res['skipped_bytes']==SIZE
                assert res['offsets']==expected
                if shape=='sparse':assert res['skipped_bytes']>60*MIB,res
                rows.append(dict(shape=shape,engine=e,ms=round(ms,3),read_bytes=res['read_bytes'],skipped_bytes=res['skipped_bytes'],hits=len(res['offsets']),mode=res['engine']))
            else:
                t=time.perf_counter();found=oracle(mem);ms=(time.perf_counter()-t)*1000;assert found==expected
                rows.append(dict(shape=shape,engine=e,ms=round(ms,3),hits=len(found)))
        finally:
            os.close(r);mem.close();os.close(fd)
for shape in ('sparse','allocated','dense-hit-cap'):
    for e in ('go','oracle'):
        group=[r for r in rows if r['shape']==shape and r['engine']==e]
        print(shape,e,'median',round(statistics.median(r['ms']for r in group),3),'ms, read/skipped',group[0].get('read_bytes'),group[0].get('skipped_bytes'),'returned',group[0]['hits'],flush=True)
(ROOT/'benchmark-raw.json').write_text(json.dumps(rows,indent=2)+'\n')
