"""Build matching source/Decky ZIPs; never strip or alter native payloads."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile

root = Path(__file__).resolve().parents[1]
version = json.loads((root / 'package.json').read_text())['version']
private_test = '--private-test' in sys.argv[1:]
args = [a for a in sys.argv[1:] if a != '--private-test']
output = Path(args[0]).resolve() if args else root.parent / 'releases'
if output == root or root in output.parents:
    raise RuntimeError('Choose an output directory outside the source tree')
output.mkdir(parents=True, exist_ok=True)
if version not in (root / 'dist/index.js').read_text():
    raise RuntimeError('UI bundle version does not match package.json; rebuild the UI')
# A marker file alone cannot authorize publication. Build a private candidate
# first and review its exact source/install digests and full file inventory in the
# separate release preflight. Never emit a public-named artifact here.
if not private_test:
    raise RuntimeError('Public packaging is disabled until exact candidate review; use --private-test')
suffix = '-NO-UNITY-PRIVATE-TEST' if private_test else ''
source = output / f'Malory-source-v{version}{suffix}.zip'
lite = output / f'Malory-Decky-v{version}{suffix}.zip'
ignored_parts = ('node_modules', '__pycache__', '.git', '.pytest_cache')
ignored_names = ('RELEASE-DRAFT.md', 'RELEASE-STATUS-PRIVATE.md', 'HANDOVER.md',
                 'AI_COLLABORATION.md', 'PUBLIC-RELEASE-READY.json', '.DS_Store')
def eligible(path):
    rel = path.relative_to(root)
    return (not any(part in ignored_parts for part in rel.parts)
            and path.suffix not in ('.pyc', '.log')
            and path.name not in ignored_names
            and not path.name.lower().startswith(('.env', 'id_rsa', 'id_ed25519'))
            and path.suffix.lower() not in ('.pem', '.key', '.pfx', '.p12'))
candidates = [p for p in root.rglob('*') if eligible(p)]
if any(p.is_symlink() for p in candidates):
    raise RuntimeError('Source packaging refused a symbolic link')
paths = sorted(p for p in candidates if p.is_file())
# Fail closed if the removed feature or generated fixture disk artifacts
# accidentally return. The full runtime requires neither.
for banned in ('malory_unity.py', 'ui/src/assembly.tsx', 'bin/Malory.Unity.dll',
               'project/Unity', 'vendor/unity', 'vendor/bepinex'):
    if (root / banned).exists():
        raise RuntimeError('Removed optional feature unexpectedly present: ' + banned)
paths = [p for p in paths if not (p.relative_to(root).parts[:2] == ('tests', 'fixtures')
                                  and p.suffix.lower() in {'.gba', '.nds', '.sav'})]
# The source prerelease intentionally lacks generated executable artifacts.
# Don't silently build an incomplete installer just because the UI was built.
required_native = (
    'bin/memscan.h', 'bin/memscan.so', 'bin/malory', 'bin/reglatch',
    'bin/mgba-fastscan', 'bin/azahar-scan.so', 'bin/eden-fastscan',
    'bin/eden-scan.so', 'bin/eden-xor.so', 'bin/eden-auto.so',
    'bin/eden-capture.so', 'bin/eden-compare.so', 'bin/eden-memscan',
    'vendor/capstone/lib/libcapstone.so', 'vendor/keystone/libkeystone.so',
)
missing = [n for n in required_native if not (root / n).is_file()]
if missing:
    raise RuntimeError('Build all native dependencies first (see BUILD-SOURCE.md): ' + ', '.join(missing))



PUBLIC_DOCS = {'README.md', 'CHANGELOG.md', 'ARCHITECTURE.md', 'NO-UNITY-SCOPE.md',
               'RELEASE-VALIDATION.md', 'THIRD-PARTY-NOTICES.md'}
def runtime(path):
    rel = path.relative_to(root)
    # Library source archives remain in the matching source ZIP, not the Decky
    # install payload; their license notices are retained in both.
    if rel.parts[0] == 'vendor' and (path.name.endswith('-source.zip') or path.name.endswith('.tar.gz')):
        return False
    return (rel.parts[0] in ('bin', 'dist', 'vendor', 'assets', 'licenses') or
            len(rel.parts) == 1 and (path.suffix in ('.py', '.lua') or
                path.name in PUBLIC_DOCS | {'package.json', 'plugin.json', 'LICENSE', 'MEMSCAN_GPL_3_LICENSE.txt'}))


for destination, files in ((source, paths), (lite, [p for p in paths if runtime(p)])):
    with zipfile.ZipFile(destination, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            archive.write(path, Path('Malory') / path.relative_to(root))
    with zipfile.ZipFile(destination) as archive:
        bad = archive.testzip()
        if bad: raise RuntimeError('Corrupt ZIP member: ' + bad)
    print(f'{destination.name}: {destination.stat().st_size} bytes, sha256 {hashlib.sha256(destination.read_bytes()).hexdigest()}')

with zipfile.ZipFile(source) as full, zipfile.ZipFile(lite) as install:
    for name in install.namelist():
        if full.read(name) != install.read(name):
            raise RuntimeError('Source/install mismatch: ' + name)
    for needed in ('main.py', 'plugin.json', 'package.json', 'dist/index.js', 'bin/memscan.so'):
        if 'Malory/' + needed not in install.namelist():
            raise RuntimeError('Missing runtime file: ' + needed)
print('ZIP integrity and source/install payload parity passed')
