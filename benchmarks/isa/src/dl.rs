//! Run-time library loading via dlopen and dlsym.
use std::ffi::{CString, c_char, c_void};
use std::path::Path;
use std::sync::Arc;

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

#[cfg(unix)]
const RTLD_NOW: i32 = 2;

/// A loaded shared library, retained for the lifetime of all `Arc` clones.
#[derive(Clone)]
pub struct Library {
    inner: Arc<Inner>,
}

struct Inner {
    module: *mut c_void,
    path: String,
}

// SAFETY: loaded shared objects remain resident and symbol lookup is thread-safe.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

impl Library {
    pub fn open(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        let module = {
            let c = CString::new(path.as_os_str().to_string_lossy().as_bytes())
                .map_err(|_| format!("NUL in {}", path.display()))?;
            // SAFETY: null-terminated path.
            unsafe { dlopen(c.as_ptr(), RTLD_NOW) }
        };
        #[cfg(not(unix))]
        let module: *mut c_void = std::ptr::null_mut();
        if module.is_null() {
            #[cfg(unix)]
            let detail = unsafe {
                let err = dlerror();
                if err.is_null() {
                    String::new()
                } else {
                    format!(
                        ": {}",
                        std::ffi::CStr::from_ptr(err).to_string_lossy()
                    )
                }
            };
            #[cfg(not(unix))]
            let detail = String::from(": unsupported platform");
            return Err(format!("cannot load {}{detail}", path.display()));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                module,
                path: path.display().to_string(),
            }),
        })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &str {
        &self.inner.path
    }

    pub fn symbol(&self, name: &str) -> Result<*mut c_void, String> {
        let c = CString::new(name).unwrap();
        #[cfg(unix)]
        // SAFETY: loaded module and null-terminated symbol name.
        let p = unsafe { dlsym(self.inner.module, c.as_ptr()) };
        #[cfg(not(unix))]
        let p: *mut c_void = std::ptr::null_mut();
        if p.is_null() {
            Err(format!("{name} missing from {}", self.inner.path))
        } else {
            Ok(p)
        }
    }

    pub fn optional_symbol(&self, name: &str) -> Option<*mut c_void> {
        self.symbol(name).ok()
    }
}

pub fn default_llvm() -> &'static Path {
    Path::new("/usr/lib/llvm-21/lib/libLLVM.so.21.1")
}

pub fn default_capstone() -> &'static Path {
    Path::new("/home/claude/projects/varcha-ws/varcha/target/capstone-bench/libcapstone.so")
}
