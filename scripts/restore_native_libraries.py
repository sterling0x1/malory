"""Restore only official pinned local wheel members; no network or execution."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PINS=ROOT/'recovered-source/native-python-dependency-pins.json'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def validated_member(path, pin):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size != pin['size']:
        raise ValueError(f'Wrong input archive shape: {path.name}')
    if sha(path.read_bytes()) != pin['sha256']:
        raise ValueError(f'Wrong archive digest: {path.name}')
    with zipfile.ZipFile(path) as z:
        data=z.read(pin['native_file'])
    if sha(data)!=pin['native_file_sha256']:
        raise ValueError(f'Unexpected official member bytes: {pin["native_file"]}')
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capstone',required=True,type=Path)
    p.add_argument('--keystone',required=True,type=Path)
    args=p.parse_args()
    pins=json.loads(PINS.read_text())
    expected={'capstone':'capstone/lib/libcapstone.so','keystone':'keystone/libkeystone.so'}
    outputs=[]
    for pkg,wheel in (('capstone',args.capstone),('keystone',args.keystone)):
        pin=pins[pkg]['wheel']
        if pin['native_file']!=expected[pkg]:raise ValueError('Unexpected pinned member path')
        data=validated_member(wheel,pin)
        dest=ROOT/'vendor'/expected[pkg]
        if dest.exists() or dest.is_symlink():
            if dest.is_symlink() or not dest.is_file() or sha(dest.read_bytes())!=sha(data):
                raise ValueError(f'Existing {pkg} library differs; resolve it manually')
        outputs.append((dest,data))
    for dest,data in outputs:
        dest.parent.mkdir(parents=True,exist_ok=True)
        if not dest.exists():
            with dest.open('xb') as f:f.write(data)
        print(dest.relative_to(ROOT), sha(data))

if __name__=='__main__':
    main()
