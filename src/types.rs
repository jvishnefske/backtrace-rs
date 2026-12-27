//! Platform dependent types.

cfg_if::cfg_if! {
    if #[cfg(feature = "std")] {
        use std::borrow::Cow;
        use std::fmt;
        use std::path::PathBuf;
        use std::prelude::v1::*;
        use std::str;
    }
}

/// A platform independent representation of a string. When working with `std`
/// enabled it is recommended to the convenience methods for providing
/// conversions to `std` types.
#[derive(Debug)]
pub enum BytesOrWideString<'a> {
    /// A slice, typically provided on Unix platforms.
    Bytes(&'a [u8]),
    /// Wide strings typically from Windows.
    Wide(&'a [u16]),
}

#[cfg(feature = "std")]
impl<'a> BytesOrWideString<'a> {
    /// Lossy converts to a `Cow<str>`, will allocate if `Bytes` is not valid
    /// UTF-8 or if `BytesOrWideString` is `Wide`.
    ///
    /// # Required features
    ///
    /// This function requires the `std` feature of the `backtrace` crate to be
    /// enabled, and the `std` feature is enabled by default.
    pub fn to_str_lossy(&self) -> Cow<'a, str> {
        use self::BytesOrWideString::*;

        match *self {
            Bytes(slice) => String::from_utf8_lossy(slice),
            Wide(wide) => Cow::Owned(String::from_utf16_lossy(wide)),
        }
    }

    /// Provides a `Path` representation of `BytesOrWideString`.
    ///
    /// # Required features
    ///
    /// This function requires the `std` feature of the `backtrace` crate to be
    /// enabled, and the `std` feature is enabled by default.
    pub fn into_path_buf(self) -> PathBuf {
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;

            if let BytesOrWideString::Bytes(slice) = self {
                return PathBuf::from(OsStr::from_bytes(slice));
            }
        }

        #[cfg(windows)]
        {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt;

            if let BytesOrWideString::Wide(slice) = self {
                return PathBuf::from(OsString::from_wide(slice));
            }
        }

        if let BytesOrWideString::Bytes(b) = self {
            if let Ok(s) = str::from_utf8(b) {
                return PathBuf::from(s);
            }
        }
        unreachable!()
    }
}

#[cfg(feature = "std")]
impl<'a> fmt::Display for BytesOrWideString<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_str_lossy().fmt(f)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::BytesOrWideString;
    use std::string::ToString;

    #[test]
    fn bytes_and_wide_strings_convert_lossily() {
        assert_eq!(
            BytesOrWideString::Bytes(b"src/lib.rs").to_str_lossy(),
            "src/lib.rs"
        );
        assert_eq!(
            BytesOrWideString::Bytes(b"a\xffb").to_str_lossy(),
            "a\u{fffd}b"
        );
        let wide: std::vec::Vec<u16> = "C:\\lib.rs".encode_utf16().collect();
        assert_eq!(BytesOrWideString::Wide(&wide).to_str_lossy(), "C:\\lib.rs");
        assert_eq!(
            BytesOrWideString::Wide(&[0xd800]).to_str_lossy(),
            "\u{fffd}"
        );
        assert_eq!(BytesOrWideString::Bytes(b"main.rs").to_string(), "main.rs");
        assert_eq!(BytesOrWideString::Wide(&wide).to_string(), "C:\\lib.rs");
    }

    #[cfg(unix)]
    #[test]
    fn unix_bytes_become_paths_unchanged() {
        use std::os::unix::ffi::OsStrExt;
        let path = BytesOrWideString::Bytes(b"/tmp/a\xff.rs").into_path_buf();
        assert_eq!(path.as_os_str().as_bytes(), b"/tmp/a\xff.rs");
    }
}
