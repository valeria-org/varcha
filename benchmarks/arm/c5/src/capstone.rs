//! Capstone 5 for AArch64, loaded at run time by [`crate::dl`]. No import
//! library or bindings crate is involved.
use crate::dl::Library;
use std::ffi::c_void;
use std::path::Path;

type Open = unsafe extern "C" fn(u32, u32, *mut usize) -> u32;
type Option_ = unsafe extern "C" fn(usize, u32, usize) -> u32;
type Malloc = unsafe extern "C" fn(usize) -> *mut Insn;
type Iter = unsafe extern "C" fn(usize, *mut *const u8, *mut usize, *mut u64, *mut Insn) -> bool;
type Free = unsafe extern "C" fn(*mut Insn, usize);
type Close = unsafe extern "C" fn(*mut usize) -> u32;

const ARCH_ARM64: u32 = 1;
const MODE_LITTLE_ENDIAN: u32 = 0;
const OPT_DETAIL: u32 = 2;
const OPT_ON: usize = 3;

/// `cs_insn` of Capstone 5.
#[repr(C)]
pub struct Insn {
    pub id: u32,
    pub address: u64,
    pub size: u16,
    pub bytes: [u8; 24],
    pub mnemonic: [u8; 32],
    pub op_str: [u8; 160],
    pub detail: *mut c_void,
}

/// One AArch64 handle with a reusable instruction.
pub struct Capstone {
    handle: usize,
    insn: *mut Insn,
    iter: Iter,
    free: Free,
    close: Close,
}

impl Capstone {
    pub fn new(dll: &Path, detail: bool) -> Result<Self, String> {
        let library = Library::open(dll)?;
        let sym = |name: &str| library.symbol(name);
        // SAFETY: the C API signatures of Capstone 5.
        unsafe {
            let open = std::mem::transmute::<*mut c_void, Open>(sym("cs_open")?);
            let option = std::mem::transmute::<*mut c_void, Option_>(sym("cs_option")?);
            let malloc = std::mem::transmute::<*mut c_void, Malloc>(sym("cs_malloc")?);
            let iter = std::mem::transmute::<*mut c_void, Iter>(sym("cs_disasm_iter")?);
            let free = std::mem::transmute::<*mut c_void, Free>(sym("cs_free")?);
            let close = std::mem::transmute::<*mut c_void, Close>(sym("cs_close")?);
            let mut handle = 0usize;
            if open(ARCH_ARM64, MODE_LITTLE_ENDIAN, &mut handle) != 0 {
                return Err("cs_open failed for AArch64".into());
            }
            if detail && option(handle, OPT_DETAIL, OPT_ON) != 0 {
                return Err("cs_option detail failed".into());
            }
            let insn = malloc(handle);
            if insn.is_null() {
                return Err("cs_malloc failed".into());
            }
            Ok(Self {
                handle,
                insn,
                iter,
                free,
                close,
            })
        }
    }

    /// Disassemble the first word of `bytes` at `ip`. Returns the length
    /// consumed, zero if rejected.
    #[inline]
    pub fn next(&mut self, bytes: &[u8], ip: u64) -> usize {
        let mut code = bytes.as_ptr();
        let mut size = bytes.len();
        let mut address = ip;
        // SAFETY: the code pointer and size describe `bytes`; the handle and
        // instruction come from cs_open and cs_malloc.
        let ok = unsafe { (self.iter)(self.handle, &mut code, &mut size, &mut address, self.insn) };
        if ok { bytes.len() - size } else { 0 }
    }

    pub fn insn(&self) -> &Insn {
        // SAFETY: allocated by cs_malloc for the handle's lifetime.
        unsafe { &*self.insn }
    }
}

impl Drop for Capstone {
    fn drop(&mut self) {
        // SAFETY: allocated by cs_malloc and cs_open, freed once.
        unsafe {
            (self.free)(self.insn, 1);
            (self.close)(&mut self.handle);
        }
    }
}
