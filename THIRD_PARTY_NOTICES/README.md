# Dependency license notices

`crates.txt` contains the license texts for runtime Rust dependencies from
`Cargo.lock`, including platform-specific dependencies. Releases provide
`LICENSES.txt` alongside the executable and executable-only ZIP downloads.
It combines these dependency notices with Kumade's `LICENSE` and `COPYRIGHT`.

To regenerate with `cargo-about 0.9.3`:

```bash
cargo fetch --locked
cargo about generate --frozen --fail -c THIRD_PARTY_NOTICES/about.toml THIRD_PARTY_NOTICES/about.hbs -o THIRD_PARTY_NOTICES/crates.txt
```

`PyrsistenceSniper-LICENSE.txt` is the MIT license of Hexastrike's
[PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper). The
persistence engine of `hunt-persistence` and `collect` (`src/persistence/engine/`)
is ported from Juntei's `persistence-hunter`, which adapts PyrsistenceSniper's
check catalogue, default profile and LOLBAS name snapshot. `LICENSES.txt` includes
this notice.

The synthetic NTFS fixture is not part of the release binaries. Its notices and
provenance are in `tests/fixtures/`.
