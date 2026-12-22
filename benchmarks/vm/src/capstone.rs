//! Capstone 5 or 6 for EVM (`CS_ARCH_EVM = 11`) and WebAssembly
//! (`CS_ARCH_WASM = 13`), loaded at run time by [`crate::dl`].
use crate::dl::Library;
use std::ffi::c_void;
use std::mem::offset_of;
use std::path::Path;

type Version = unsafe extern "C" fn(*mut i32, *mut i32) -> u32;
type Support = unsafe extern "C" fn(i32) -> bool;
type Open = unsafe extern "C" fn(u32, u32, *mut usize) -> u32;
type Option_ = unsafe extern "C" fn(usize, u32, usize) -> u32;
type Malloc = unsafe extern "C" fn(usize) -> *mut Insn;
type Iter = unsafe extern "C" fn(usize, *mut *const u8, *mut usize, *mut u64, *mut Insn) -> bool;
type Free = unsafe extern "C" fn(*mut Insn, usize);
type Close = unsafe extern "C" fn(*mut usize) -> u32;

pub const ARCH_EVM: u32 = 11;
pub const ARCH_WASM: u32 = 13;
const MODE_DEFAULT: u32 = 0;
const OPT_DETAIL: u32 = 2;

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

/// `cs_insn` of Capstone 6, which adds the alias ID and three flags.
#[repr(C)]
pub struct Insn6 {
    pub id: u32,
    pub alias_id: u64,
    pub address: u64,
    pub size: u16,
    pub bytes: [u8; 24],
    pub mnemonic: [u8; 32],
    pub op_str: [u8; 160],
    pub is_alias: bool,
    pub uses_alias_details: bool,
    pub illegal: bool,
    pub detail: *mut c_void,
}

/// One Capstone handle with a reusable `cs_insn`.
pub struct Capstone {
    handle: usize,
    insn: *mut Insn,
    major: i32,
    minor: i32,
    mnemonic: usize,
    iter: Iter,
    free: Free,
    close: Close,
}

impl Capstone {
    pub fn new(dll: &Path, arch: u32, detail: bool) -> Result<Self, String> {
        let library = Library::open(dll)?;
        let sym = |name: &str| library.symbol(name);
        // SAFETY: Capstone C API signatures for v5/v6.
        unsafe {
            let version = std::mem::transmute::<*mut c_void, Version>(sym("cs_version")?);
            let (mut major, mut minor) = (0, 0);
            version(&mut major, &mut minor);
            let (on, mnemonic) = match major {
                5 => (3, offset_of!(Insn, mnemonic)),
                6 => (1, offset_of!(Insn6, mnemonic)),
                _ => return Err(format!("Capstone {major}.{minor} is not supported")),
            };
            let support = std::mem::transmute::<*mut c_void, Support>(sym("cs_support")?);
            if !support(arch as i32) {
                return Err(format!("Capstone {major}.{minor} lacks arch {arch}"));
            }
            let open = std::mem::transmute::<*mut c_void, Open>(sym("cs_open")?);
            let option = std::mem::transmute::<*mut c_void, Option_>(sym("cs_option")?);
            let malloc = std::mem::transmute::<*mut c_void, Malloc>(sym("cs_malloc")?);
            let iter = std::mem::transmute::<*mut c_void, Iter>(sym("cs_disasm_iter")?);
            let free = std::mem::transmute::<*mut c_void, Free>(sym("cs_free")?);
            let close = std::mem::transmute::<*mut c_void, Close>(sym("cs_close")?);
            let mut handle = 0usize;
            if open(arch, MODE_DEFAULT, &mut handle) != 0 {
                return Err(format!("cs_open failed for arch {arch}"));
            }
            if detail && option(handle, OPT_DETAIL, on) != 0 {
                close(&mut handle);
                return Err(format!("cs_option(DETAIL) failed for arch {arch}"));
            }
            let insn = malloc(handle);
            if insn.is_null() {
                close(&mut handle);
                return Err("cs_malloc failed".into());
            }
            Ok(Self {
                handle,
                insn,
                major,
                minor,
                mnemonic,
                iter,
                free,
                close,
            })
        }
    }

    pub fn version(&self) -> (i32, i32) {
        (self.major, self.minor)
    }

    /// Disassemble the first instruction at `bytes` with address `ip`.
    /// Returns the number of bytes consumed, or 0 if rejected.
    #[inline]
    pub fn next(&mut self, bytes: &[u8], ip: u64) -> usize {
        let mut code = bytes.as_ptr();
        let mut size = bytes.len();
        let mut address = ip;
        // SAFETY: `code`/`size` describe `bytes`, and `handle`/`insn` are live.
        let ok = unsafe { (self.iter)(self.handle, &mut code, &mut size, &mut address, self.insn) };
        if ok { bytes.len() - size } else { 0 }
    }

    /// Instruction ID and first mnemonic byte from the last decode.
    #[inline]
    pub fn key(&self) -> (u32, u8) {
        // SAFETY: `insn` was allocated by `cs_malloc` for the active layout.
        unsafe {
            let p = self.insn.cast::<u8>();
            (p.cast::<u32>().read(), p.add(self.mnemonic).read())
        }
    }
}

impl Drop for Capstone {
    fn drop(&mut self) {
        // SAFETY: allocated by `cs_malloc` and `cs_open`, freed once.
        unsafe {
            (self.free)(self.insn, 1);
            (self.close)(&mut self.handle);
        }
    }
}
