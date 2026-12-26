# Fuzzing

Three [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) targets cover the parts of
this crate that read untrusted bytes. They reach crate internals through `backtrace::__fuzzing`,
which only the internal `fuzzing` feature builds (Linux only), and which is not public API.

| Target | Input | Oracles |
| --- | --- | --- |
| `maps_line` | One line of `/proc/self/maps` | The parser, which skips bounds checks with `get_unchecked`, agrees with a plain safe reimplementation on every input. |
| `symbolize_elf` | An ELF object followed by two little-endian `u64` probe addresses | Parses the object, loads its (zlib, zstd or GNU-compressed) DWARF, and looks up the probes in the symbol table and DWARF. Checks for no panic, no undefined behaviour, and no allocation the input can't justify. Split DWARF is not followed, so nothing outside the input is read. |
| `symbol_name` | A symbol name | Demangles (Rust and C++) and formats it. Checks that the raw bytes come back unchanged and that `as_str` returns them exactly when they are UTF-8. |

Seed corpora live in `corpus/<target>/`. They hold lines of `/proc/self/maps` and the samples in
the parser's unit tests, small objects and executables built by gcc with plain, `-gz=zlib`,
`-gz=zstd` and `-gz=zlib-gnu` debug info, and mangled Rust (legacy and v0) and C++ names.

## Running locally

Needs a nightly toolchain and `cargo install cargo-fuzz`:

```sh
cd fuzz
cargo +nightly fuzz run symbolize_elf corpus-run/symbolize_elf corpus/symbolize_elf -- -max_total_time=60
```

New inputs go to `corpus-run/` (ignored by git), so the checked-in seeds stay small.

## CI

`.github/workflows/fuzz.yml` runs each target for 60 seconds on every pull request and push to
`main`, for 10 minutes every day, and for a chosen time on manual dispatch. The corpus grown by
earlier runs is restored from the Actions cache, and crashing inputs are uploaded as artifacts.
