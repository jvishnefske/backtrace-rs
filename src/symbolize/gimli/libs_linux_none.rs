// linux-none: a static executable is the only object, and its program
// headers come from the auxiliary vector (what dl_iterate_phdr would report).

use super::mystd::env;
use super::{Library, LibrarySegment};
use alloc::vec::Vec;
use linux_none_rt::elf;

pub(super) fn native_libraries() -> Vec<Library> {
    let headers = elf::program_headers();
    if headers.is_empty() {
        return Vec::new();
    }
    let mut libs = Vec::new();
    libs.push(Library {
        name: env::current_exe().unwrap_or_default().into_os_string(),
        segments: headers
            .iter()
            .map(|header| LibrarySegment {
                len: header.p_memsz as usize,
                stated_virtual_memory_address: header.p_vaddr as usize,
            })
            .collect(),
        bias: elf::executable_bias(),
    });
    libs
}
