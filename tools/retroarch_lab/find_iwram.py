import os, re, subprocess, sys, time
M=b'MALORY-LAB-TEST!'
for core in sys.argv[2:]:
    p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', f'roms/lab.{sys.argv[1]}', '120'], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
    sysptr=None
    for line in p.stdout:
        m=re.match(r'mem system (0x[0-9a-f]+)',line)
        if m: sysptr=int(m[1],16)
        if line.startswith('ready'): break
    time.sleep(0.3)
    fd=os.open(f'/proc/{p.pid}/mem',os.O_RDONLY)
    hits=[]
    for l in open(f'/proc/{p.pid}/maps'):
        r=l.split()
        if not r[1].startswith('rw'): continue
        a,b=(int(x,16) for x in r[0].split('-'))
        try: d=os.pread(fd,b-a,a)
        except OSError: continue
        i=d.find(M)
        while i>=0:
            hits.append((a+i, r[5] if len(r)>5 else ''))
            i=d.find(M,i+1)
    out=[]
    for h,name in hits:
        iw=h-0x100+0x10-0x100*0 if False else h-0xF0
        c1=int.from_bytes(os.pread(fd,4,iw),'little'); time.sleep(0.1); c2=int.from_bytes(os.pread(fd,4,iw),'little')
        hdr=int.from_bytes(os.pread(fd,8,iw-8),'little')
        out.append(f'{h:#x} rel_sys={h-sysptr:+#x} counter {c1}->{c2} hdr={hdr:#x} {name[-30:]}')
    print(core, 'system', hex(sysptr)); print('   '+'\n   '.join(out))
    os.close(fd); p.terminate(); p.wait()
