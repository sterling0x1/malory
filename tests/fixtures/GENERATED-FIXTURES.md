# Synthetic emulator fixture sources

The generated test ROMs and empty test save are excluded from the source
package and never included in the install payload. They are original,
tiny counter programs; no third-party game or user's save is required.

For GBA, install/build the pinned Keystone dependency as described in the
project and run `python tests/fixtures/gba/make_rom.py` from the Malory root.
For NDS, run from `tests/fixtures/nds/`:
`python make_rom.py`, `python make_rom2.py`, `python make_rom3.py`.
An empty GBA test save, if required by a fixture harness, is generated locally.
The independently generated files matched these SHA-256 checksums before
exclusion from this package.

```text
396ce5896a865991d5cd471d38294f16dbf173db0ed73863398c44909e334364  tests/fixtures/gba/rrp_test.gba
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  tests/fixtures/gba/rrp_test.sav
a41f016501ac0df3c9fef45b0f31aa657016acc0ac80c002f5ca25464542c850  tests/fixtures/nds/rrp_test.nds
b014e84a6442da013d7a208d9efaaad2caf7a9ae2bd615854a33a925175403b5  tests/fixtures/nds/rrp_test2.nds
6c260ccf58742abf219004cb7bee4d6c1a32d79b2b848e131043e69f8bee8b42  tests/fixtures/nds/rrp_test3.nds
```
