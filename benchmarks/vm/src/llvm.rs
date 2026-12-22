//! LLVM-C disassembler for WebAssembly (`wasm32-unknown-linux-gnu`), loaded
//! at run time by [`crate::dl`].
use crate::dl::Library;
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

/// One WebAssembly disassembler context with configured target features.
pub struct Disasm {
    dc: *mut c_void,
    disasm: DisasmInstruction,
    dispose: Dispose,
}

impl Disasm {
    pub fn new(dll: &Path, features: &str) -> Result<Self, String> {
        let library = Library::open(dll)?;
        let sym = |name: &str| library.symbol(name);
        for part in [
            "TargetInfo",
            "Target",
            "TargetMC",
            "AsmPrinter",
            "Disassembler",
        ] {
            // SAFETY: LLVMInitializeWebAssembly* take no arguments.
            unsafe {
                let f: Init = std::mem::transmute(sym(&format!("LLVMInitializeWebAssembly{part}"))?);
                f();
            }
        }
        // SAFETY: LLVM 21 C API signatures.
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
        let triple = CString::new("wasm32-unknown-linux-gnu").unwrap();
        let cpu = CString::new("").unwrap();
        let feats = CString::new(features).map_err(|_| "NUL in LLVM features".to_string())?;
        // SAFETY: valid null-terminated strings; no callbacks.
        let dc = unsafe {
            create(
                triple.as_ptr(),
                cpu.as_ptr(),
                feats.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if dc.is_null() {
            return Err("LLVMCreateDisasmCPUFeatures failed for wasm32".into());
        }
        Ok(Self {
            dc,
            disasm,
            dispose,
        })
    }

    /// Disassemble one instruction at the start of `bytes` into `out`.
    /// Returns bytes consumed, or 0 if rejected.
    #[inline]
    pub fn disassemble(&self, bytes: &[u8], ip: u64, out: &mut [u8]) -> usize {
        // SAFETY: live context, valid input and output buffers.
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

    /// Decode the null-terminated text written by the previous call.
    #[allow(dead_code)]
    pub fn text(out: &[u8]) -> &str {
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        std::str::from_utf8(&out[..end]).unwrap_or("")
    }
}

impl Drop for Disasm {
    fn drop(&mut self) {
        // SAFETY: created by `LLVMCreateDisasmCPUFeatures` and freed once.
        unsafe { (self.dispose)(self.dc) }
    }
}
