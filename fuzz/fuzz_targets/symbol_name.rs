//! Demangles and formats an arbitrary symbol name.
//!
//! Oracles: no panic, the raw bytes come back unchanged, and `as_str` gives back the bytes exactly
//! when they are UTF-8.
#![no_main]
#![forbid(unsafe_code)]

use std::fmt::Write;

use backtrace::SymbolName;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let name = SymbolName::new(data);
    assert_eq!(name.as_bytes(), data);
    assert_eq!(name.as_str(), std::str::from_utf8(data).ok());
    let mut out = String::new();
    let _ = write!(out, "{name}");
    let _ = write!(out, "{name:#}");
    let _ = write!(out, "{name:?}");
});
