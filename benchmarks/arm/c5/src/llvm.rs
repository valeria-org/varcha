//! The LLVM-C disassembler, loaded at run time with LoadLibraryW and
//! GetProcAddress. No import library or bindings crate is involved.
use std::ffi::{CString, c_char, c_void};
use std::path::Path;

type CreateCpuFeatures = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
    i32,
    *const c_void,
    *const c_void,
) -> *mut c_void;
type DisasmInstruction =
    unsafe extern "C" fn(*mut c_void, *const u8, u64, u64, *mut c_char, usize) -> usize;
type Dispose = unsafe extern "C" fn(*mut c_void);
type Init = unsafe extern "C" fn();

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
}

/// One AArch64 context with every feature (`+all`).
pub struct Disasm {
    dc: *mut c_void,
    disasm: DisasmInstruction,
    dispose: Dispose,
}

impl Disasm {
    pub fn new(dll: &Path) -> Result<Self, String> {
        let wide: Vec<u16> = dll
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: a null-terminated wide path.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(format!("LoadLibraryW failed for {}", dll.display()));
        }
        let sym = |name: &str| -> Result<*mut c_void, String> {
            let c = CString::new(name).unwrap();
            // SAFETY: a loaded module and a null-terminated name.
            let p = unsafe { GetProcAddress(module, c.as_ptr()) };
            if p.is_null() {
                Err(format!("{name} missing from {}", dll.display()))
            } else {
                Ok(p)
            }
        };
        for part in [
            "TargetInfo",
            "Target",
            "TargetMC",
            "AsmPrinter",
            "Disassembler",
        ] {
            // SAFETY: LLVMInitializeAArch64* take no arguments.
            unsafe {
                let f: Init = std::mem::transmute(sym(&format!("LLVMInitializeAArch64{part}"))?);
                f();
            }
        }
        // SAFETY: the C API signatures of LLVM 21.
        let (create, disasm, dispose) = unsafe {
            (
                std::mem::transmute::<*mut c_void, CreateCpuFeatures>(sym(
                    "LLVMCreateDisasmCPUFeatures",
                )?),
                std::mem::transmute::<*mut c_void, DisasmInstruction>(sym(
                    "LLVMDisasmInstruction",
                )?),
                std::mem::transmute::<*mut c_void, Dispose>(sym("LLVMDisasmDispose")?),
            )
        };
        let triple = CString::new("aarch64-unknown-linux-gnu").unwrap();
        let cpu = CString::new("").unwrap();
        let features = CString::new("+all").unwrap();
        // SAFETY: valid strings; no callbacks.
        let dc = unsafe {
            create(
                triple.as_ptr(),
                cpu.as_ptr(),
                features.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if dc.is_null() {
            return Err("LLVMCreateDisasmCPUFeatures failed".into());
        }
        Ok(Self {
            dc,
            disasm,
            dispose,
        })
    }

    /// Disassemble the word at the start of `bytes` into `out`, returning
    /// the consumed length (zero if rejected). The text is null-terminated.
    #[inline]
    pub fn disassemble(&self, bytes: &[u8], ip: u64, out: &mut [u8]) -> usize {
        // SAFETY: the context is live, both buffers are valid for their
        // lengths, and LLVM writes at most `out.len()` bytes.
        unsafe {
            (self.disasm)(
                self.dc,
                bytes.as_ptr(),
                bytes.len() as u64,
                ip,
                out.as_mut_ptr().cast(),
                out.len(),
            )
        }
    }

    /// The text written by the last call into `out`.
    pub fn text(out: &[u8]) -> &str {
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        std::str::from_utf8(&out[..end]).unwrap_or("")
    }
}

impl Drop for Disasm {
    fn drop(&mut self) {
        // SAFETY: created by LLVMCreateDisasmCPUFeatures and not yet freed.
        unsafe { (self.dispose)(self.dc) }
    }
}
