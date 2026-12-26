//! Parses arbitrary text as one line of `/proc/self/maps`.
//!
//! Oracle: the parser (which skips bounds checks with `get_unchecked`) agrees with a plain safe
//! reimplementation of the same format on every input.
#![no_main]
#![forbid(unsafe_code)]

use std::ffi::OsString;

use backtrace::__fuzzing::parse_maps_line;
use libfuzzer_sys::fuzz_target;

/// Splits off the next field: skips leading spaces, then takes everything up to the next space.
fn next_field<'a>(rest: &mut &'a str) -> &'a str {
    let trimmed = rest.trim_start_matches(' ');
    match trimmed.split_once(' ') {
        Some((field, tail)) => {
            *rest = tail;
            field
        }
        None => {
            *rest = "";
            trimmed
        }
    }
}

/// The same format, parsed with safe code only.
fn reference(line: &str) -> Option<((usize, usize), u64, OsString)> {
    let mut rest = line;
    let fields: Vec<&str> = (0..5).map(|_| next_field(&mut rest)).collect();
    if fields.iter().any(|f| f.is_empty()) {
        return None;
    }
    let (start, limit) = fields[0].split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let limit = usize::from_str_radix(limit, 16).ok()?;
    let offset = u64::from_str_radix(fields[2], 16).ok()?;
    Some(((start, limit), offset, rest.trim_ascii_start().into()))
}

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let parsed = parse_maps_line(line).map(|m| (m.address, m.offset, m.pathname));
    assert_eq!(parsed, reference(line));
});
