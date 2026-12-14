//! Run-time library loading for the reference engines: LoadLibraryW and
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

/// A loaded library. It stays loaded for the life of the process.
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
            // SAFETY: a null-terminated wide path.
            unsafe { LoadLibraryW(wide.as_ptr()) }
        };
        #[cfg(unix)]
        let module = {
            let c = CString::new(path.as_os_str().to_string_lossy().as_bytes())
                .map_err(|_| format!("NUL in {}", path.display()))?;
            // SAFETY: a null-terminated path.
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

    /// The address of an exported symbol.
    pub fn symbol(&self, name: &str) -> Result<*mut c_void, String> {
        let c = CString::new(name).unwrap();
        #[cfg(windows)]
        // SAFETY: a loaded module and a null-terminated name.
        let p = unsafe { GetProcAddress(self.module, c.as_ptr()) };
        #[cfg(unix)]
        // SAFETY: a loaded module and a null-terminated name.
        let p = unsafe { dlsym(self.module, c.as_ptr()) };
        if p.is_null() {
            Err(format!("{name} missing from {}", self.path))
        } else {
            Ok(p)
        }
    }
}

/// LLVM-C of LLVM 21 at its usual install location.
pub fn default_llvm() -> &'static Path {
    if cfg!(windows) {
        Path::new("C:/LLVM21/bin/LLVM-C.dll")
    } else {
        Path::new("/usr/lib/llvm-21/lib/libLLVM.so.21.1")
    }
}
