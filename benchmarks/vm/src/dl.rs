//! Run-time library loading for reference engines: LoadLibraryW and
//! GetProcAddress on Windows, dlopen and dlsym elsewhere. No import library
//! or bindings crate is involved.
use std::ffi::{CString, c_char, c_void};
use std::path::Path;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
}

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(module: *mut c_void, name: *const c_char) -> *mut c_void;
}

#[cfg(unix)]
const RTLD_NOW: i32 = 2;

/// A loaded shared library. Stays loaded for the lifetime of the process.
pub struct Library {
    module: *mut c_void,
    path: String,
}

impl Library {
    pub fn open(path: &Path) -> Result<Self, String> {
        #[cfg(windows)]
        let module = {
            let wide: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect();
            // SAFETY: null-terminated UTF-16 path.
            unsafe { LoadLibraryW(wide.as_ptr()) }
        };
        #[cfg(unix)]
        let module = {
            let c = CString::new(path.as_os_str().to_string_lossy().as_bytes())
                .map_err(|_| format!("NUL in {}", path.display()))?;
            // SAFETY: null-terminated path.
            unsafe { dlopen(c.as_ptr(), RTLD_NOW) }
        };
        if module.is_null() {
            return Err(format!("cannot load {}", path.display()));
        }
        Ok(Self {
            module,
            path: path.display().to_string(),
        })
    }

    /// Resolve an exported symbol address.
    pub fn symbol(&self, name: &str) -> Result<*mut c_void, String> {
        let c = CString::new(name).unwrap();
        #[cfg(windows)]
        // SAFETY: loaded module and null-terminated symbol name.
        let p = unsafe { GetProcAddress(self.module, c.as_ptr()) };
        #[cfg(unix)]
        // SAFETY: loaded module and null-terminated symbol name.
        let p = unsafe { dlsym(self.module, c.as_ptr()) };
        if p.is_null() {
            Err(format!("{name} missing from {}", self.path))
        } else {
            Ok(p)
        }
    }
}

/// Default LLVM-C 21 shared library path.
pub fn default_llvm() -> &'static Path {
    if cfg!(windows) {
        Path::new("C:/LLVM21/bin/LLVM-C.dll")
    } else {
        Path::new("/usr/lib/llvm-21/lib/libLLVM.so.21.1")
    }
}

/// Default multi-arch Capstone 6 shared library path in the sibling build dir.
pub fn default_capstone() -> &'static Path {
    Path::new("/home/claude/projects/varcha-ws/varcha/target/capstone-bench/libcapstone.so")
}
