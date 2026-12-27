import os, re, subprocess, sys, time, struct
M=b'MALORY-LAB-TEST!'
for core in sys.argv[1:]:
    p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', 'roms/lab.gba', '120'], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
    sysptr=None
    for line in p.stdout:
        m=re.match(r'mem system (0x[0-9a-f]+)',line)
        if m: sysptr=int(m[1],16)
        if line.startswith('ready'): break
    time.sleep(0.3)
    fd=os.open(f'/proc/{p.pid}/mem',os.O_RDONLY)
    path=os.path.realpath(f'../cores/{core}_libretro.so')
    rows=[l.split() for l in open(f'/proc/{p.pid}/maps')]
    base=min(int(r[0].split('-')[0],16) for r in rows if len(r)>5 and r[5]==path)
    # iwram = marker hit with incrementing counter
    iw=None
    for r in rows:
        if not r[1].startswith('rw'): continue
        a,b=(int(x,16) for x in r[0].split('-'))
        try: d=os.pread(fd,b-a,a)
        except OSError: continue
        i=d.find(M)
        while i>=0:
            h=a+i-0x100
            c1=os.pread(fd,4,h); time.sleep(0.05)
            if os.pread(fd,4,h)!=c1: iw=h
            i=d.find(M,i+1)
    # globals in core rw segments (incl. bss anon right after)
    segs=[]; last_end=None
    for r in rows:
        a,b=(int(x,16) for x in r[0].split('-'))
        if len(r)>5 and r[5]==path: last_end=b
        if r[1].startswith('rw') and ((len(r)>5 and r[5]==path) or (last_end==a and len(r)<6)):
            segs.append((a,b)); last_end=b if len(r)<6 else last_end
    found=[]
    for a,b in segs:
        d=os.pread(fd,b-a,a)
        for off in range(0,len(d)-7,8):
            v,=struct.unpack_from('<Q',d,off)
            if v in (sysptr,iw): found.append(f"{'SYS' if v==sysptr else 'IW '}@core+{a+off-base:#x}")
    rd=lambda a: struct.unpack('<Q',os.pread(fd,8,a))[0]
    rd4=lambda a: struct.unpack('<I',os.pread(fd,4,a))[0]
    for f in [f for f in found if f.startswith('SYS')][1:2]:
        if True:
            x=base+int(f.split('+')[1],16)
            print('   ', f, 'mask', hex(rd4(x+8)), 'next', hex(rd(x+16)), 'mask', hex(rd4(x+24)), '| +0x1000', hex(rd(x+0x1000)), '+0x1008', hex(rd(x+0x1008)), 'pages', [hex(rd(x+8*k)-sysptr) for k in range(9)])
            break
    print(core, 'iw-sys', hex(iw-sysptr) if iw else None, found[:12])
    os.close(fd); p.terminate(); p.wait()
