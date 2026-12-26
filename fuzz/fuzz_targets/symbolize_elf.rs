//! Symbolizes probe addresses against an arbitrary ELF object.
//!
//! The input is the object followed by two little-endian `u64` probe addresses. Oracles: no
//! panic, no undefined behaviour, and no allocation the input cannot justify (libFuzzer's malloc
//! limit catches sizes taken on trust from section headers).
#![no_main]
#![forbid(unsafe_code)]

use backtrace::__fuzzing::symbolize_elf;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(split) = data.len().checked_sub(16) else {
        return;
    };
    let (object, tail) = data.split_at(split);
    let probes = [
        u64::from_le_bytes(tail[..8].try_into().unwrap()),
        u64::from_le_bytes(tail[8..].try_into().unwrap()),
        0,
    ];
    let found = symbolize_elf(object, &probes);
    assert!(found.parsed || !found.dwarf);
    assert!(found.symtab_names <= probes.len());
});
