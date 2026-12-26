//! Entry points for the fuzz targets in `fuzz/`, built only with the internal `fuzzing` feature.
//!
//! They drive the parsers that read untrusted bytes: lines of `/proc/self/maps`, ELF objects,
//! their compressed sections, and the DWARF in them.

use super::elf::Object;
use super::mystd::ffi::OsString;
use super::parse_running_mmaps::MapsEntry;
use super::{Context, Stash};
use core::str::FromStr;

/// One parsed line of `/proc/self/maps`.
pub struct MapsLine {
    /// Start (inclusive) and limit (exclusive) of the mapped address range.
    pub address: (usize, usize),
    /// Offset into the mapped file.
    pub offset: u64,
    /// The mapped file's path, empty for an anonymous mapping.
    pub pathname: OsString,
}

/// Parses one line of `/proc/self/maps`.
pub fn parse_maps_line(line: &str) -> Option<MapsLine> {
    let entry = MapsEntry::from_str(line).ok()?;
    let (address, offset, pathname) = entry.fields();
    Some(MapsLine {
        address,
        offset,
        pathname: pathname.clone(),
    })
}

/// What symbolizing one probe address found.
#[derive(Default)]
pub struct Symbolized {
    /// Whether the data parsed as an ELF object.
    pub parsed: bool,
    /// Whether the object's DWARF loaded.
    pub dwarf: bool,
    /// The symbol table names found for the probes.
    pub symtab_names: usize,
    /// The DWARF frames found for the probes.
    pub frames: usize,
}

/// Parses `data` as an ELF object, loads its (possibly compressed) DWARF sections, and looks up
/// every probe address in its symbol table and DWARF.
///
/// Split DWARF is not followed, so nothing outside `data` is read.
pub fn symbolize_elf(data: &[u8], probes: &[u64]) -> Symbolized {
    let mut found = Symbolized::default();
    let stash = Stash::new();
    let Some(object) = Object::parse(data) else {
        return found;
    };
    found.parsed = true;
    let _ = object.build_id();
    for &probe in probes {
        if object.search_symtab(probe).is_some() {
            found.symtab_names += 1;
        }
    }

    let Some(cx) = Context::new(&stash, object, None, None) else {
        return found;
    };
    found.dwarf = true;
    for &probe in probes {
        // Split DWARF is not followed, so nothing outside `data` is read.
        let frames = cx.find_frames_with(probe, |_| None);
        let Ok(mut frames) = frames else {
            continue;
        };
        while let Ok(Some(frame)) = frames.next() {
            found.frames += 1;
            if let Some(function) = frame.function {
                let _ = function.raw_name();
            }
            if let Some(location) = frame.location {
                let _ = (location.file, location.line, location.column);
            }
        }
    }
    found
}
