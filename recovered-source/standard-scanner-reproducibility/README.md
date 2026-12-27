# Standard scanner build evidence

The private v0.9.6 installer retains its original prior-version runtime binaries.
Two isolated cold builds of the unchanged recovered ordinary scanner sources
with Go 1.23.2 and GCC 14.2.0 produced matching fresh binaries for seven standard
scanner helpers. The header matches its original and public shared-library
exports are unchanged. The native-build-hashes.tsv records original versus
fresh hashes and self-owned fixture test evidence is described in release
validation. This is not an assertion that old binaries are byte-reproducible
or that replacement builds are safe on actual hardware. Do not replace a
working installed plugin's binaries on this evidence alone.
