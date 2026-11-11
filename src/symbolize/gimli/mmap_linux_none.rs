// linux-none: mmap(2) through linux_none_rt (there is no libc to call).

use super::mystd::fs::File;
use super::mystd::os::unix::prelude::*;
use core::ops::Deref;
use core::slice;
use linux_none_rt::sys;

pub struct Mmap {
    ptr: usize,
    len: usize,
}

impl Mmap {
    pub unsafe fn map(file: &File, len: usize, offset: u64) -> Option<Mmap> {
        let ptr = unsafe {
            sys::mmap(
                0,
                len,
                sys::PROT_READ,
                sys::MAP_PRIVATE,
                file.as_raw_fd(),
                offset.try_into().ok()?,
            )
        }
        .ok()?;
        Some(Mmap { ptr, len })
    }
}

impl Deref for Mmap {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        let r = unsafe { sys::munmap(self.ptr, self.len) };
        debug_assert!(r.is_ok());
    }
}
