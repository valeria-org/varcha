//! Multi-target LLVM-C 21 disassembler wrapper loaded at run time via [`crate::dl`].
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
type GetVersion = unsafe extern "C" fn(*mut u32, *mut u32, *mut u32);

/// Loaded LLVM-C library with ARM, Mips, PowerPC, and RISCV targets initialized.
#[derive(Clone)]
pub struct LlvmLib {
    _library: Library,
    version: String,
    create: CreateCpuFeatures,
    disasm: DisasmInstruction,
    dispose: Dispose,
}

impl LlvmLib {
    pub fn load(path: &Path) -> Result<Self, String> {
        let library = Library::open(path)?;
        for target in ["ARM", "Mips", "PowerPC", "RISCV"] {
            for part in [
                "TargetInfo",
                "Target",
                "TargetMC",
                "AsmPrinter",
                "Disassembler",
            ] {
                let name = format!("LLVMInitialize{target}{part}");
                // SAFETY: LLVMInitialize* functions take no arguments.
                unsafe {
                    let f: Init = std::mem::transmute(library.symbol(&name)?);
                    f();
                }
            }
        }
        let version = match library.optional_symbol("LLVMGetVersion") {
            Some(sym) => {
                // SAFETY: LLVMGetVersion(unsigned *Major, unsigned *Minor, unsigned *Patch).
                unsafe {
                    let f: GetVersion = std::mem::transmute(sym);
                    let (mut maj, mut min, mut pat) = (0u32, 0u32, 0u32);
                    f(&mut maj, &mut min, &mut pat);
                    format!("{maj}.{min}.{pat}")
                }
            }
            None => "unknown".into(),
        };
        // SAFETY: LLVM-C 21 API signatures.
        let (create, disasm, dispose) = unsafe {
            (
                std::mem::transmute::<*mut c_void, CreateCpuFeatures>(
                    library.symbol("LLVMCreateDisasmCPUFeatures")?,
                ),
                std::mem::transmute::<*mut c_void, DisasmInstruction>(
                    library.symbol("LLVMDisasmInstruction")?,
                ),
                std::mem::transmute::<*mut c_void, Dispose>(
                    library.symbol("LLVMDisasmDispose")?,
                ),
            )
        };
        Ok(Self {
            _library: library,
            version,
            create,
            disasm,
            dispose,
        })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn open(&self, triple: &str, cpu: &str, features: &str) -> Result<LlvmDisasm, String> {
        let c_triple = CString::new(triple).unwrap();
        let c_cpu = CString::new(cpu).unwrap();
        let c_features = CString::new(features).unwrap();
        // SAFETY: valid NUL-terminated C strings; no callbacks.
        let dc = unsafe {
            (self.create)(
                c_triple.as_ptr(),
                c_cpu.as_ptr(),
                c_features.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if dc.is_null() {
            return Err(format!(
                "LLVMCreateDisasmCPUFeatures failed for triple={triple} cpu={cpu} features={features}"
            ));
        }
        Ok(LlvmDisasm {
            dc,
            disasm: self.disasm,
            dispose: self.dispose,
        })
    }
}

/// One LLVM-C disassembler context.
pub struct LlvmDisasm {
    dc: *mut c_void,
    disasm: DisasmInstruction,
    dispose: Dispose,
}

impl LlvmDisasm {
    /// Disassemble the instruction at the start of `bytes` into `out`.
    /// Returns consumed byte length, or `0` if rejected.
    #[inline]
    pub fn disassemble(&self, bytes: &[u8], ip: u64, out: &mut [u8]) -> usize {
        // SAFETY: live context, valid slices, LLVM writes at most `out.len()` bytes.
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

    #[inline]
    pub fn first_and_last(out: &[u8]) -> (u8, u8) {
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        if end == 0 {
            (0, 0)
        } else {
            (out[0], out[end - 1])
        }
    }

    #[allow(dead_code)]
    pub fn text(out: &[u8]) -> &str {
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        std::str::from_utf8(&out[..end]).unwrap_or("")
    }
}

impl Drop for LlvmDisasm {
    fn drop(&mut self) {
        // SAFETY: created by LLVMCreateDisasmCPUFeatures and disposed once.
        unsafe { (self.dispose)(self.dc) }
    }
}
