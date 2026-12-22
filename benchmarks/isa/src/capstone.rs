//! Multi-arch Capstone 5/6 wrapper loaded at run time via [`crate::dl`].
//!
//! Architecture, mode, option, and `cs_insn` definitions match Capstone
//! `6.0.0-Alpha11` (`b2bf6327b5`).
use crate::dl::Library;
use std::ffi::c_void;
use std::mem::offset_of;
use std::path::Path;

type Version = unsafe extern "C" fn(*mut i32, *mut i32) -> u32;
type Open = unsafe extern "C" fn(u32, u32, *mut usize) -> u32;
type Option_ = unsafe extern "C" fn(usize, u32, usize) -> u32;
type Malloc = unsafe extern "C" fn(usize) -> *mut c_void;
type Iter = unsafe extern "C" fn(usize, *mut *const u8, *mut usize, *mut u64, *mut c_void) -> bool;
type Free = unsafe extern "C" fn(*mut c_void, usize);
type Close = unsafe extern "C" fn(*mut usize) -> u32;
type Support = unsafe extern "C" fn(i32) -> bool;

pub const CS_ARCH_ARM: u32 = 0;
pub const CS_ARCH_MIPS: u32 = 3;
pub const CS_ARCH_PPC: u32 = 5;
pub const CS_ARCH_RISCV: u32 = 15;

pub const CS_MODE_LITTLE_ENDIAN: u32 = 0;
pub const CS_MODE_BIG_ENDIAN: u32 = 1 << 31;

// ARM / Thumb
pub const CS_MODE_ARM: u32 = 0;
pub const CS_MODE_THUMB: u32 = 1 << 4;
pub const CS_MODE_V8: u32 = 1 << 6;

// MIPS
pub const CS_MODE_MIPS16: u32 = 1 << 1;
pub const CS_MODE_MIPS32: u32 = 1 << 2;
pub const CS_MODE_MICRO: u32 = 1 << 4;
pub const CS_MODE_MIPS32R2: u32 = 1 << 7;
pub const CS_MODE_MIPS32R6: u32 = 1 << 10;
pub const CS_MODE_MIPS64R6: u32 = 1 << 17;
pub const CS_MODE_MICRO32R6: u32 = CS_MODE_MICRO | CS_MODE_MIPS32R6;

// PowerPC
pub const CS_MODE_64: u32 = 1 << 3;
pub const CS_MODE_PWR9: u32 = 1 << 11;
pub const CS_MODE_PWR10: u32 = 1 << 12;

// RISC-V
pub const CS_MODE_RISCV32: u32 = 1 << 0;
pub const CS_MODE_RISCV64: u32 = 1 << 1;
pub const CS_MODE_RISCV_C: u32 = 1 << 2;
pub const CS_MODE_RISCV_FD: u32 = 1 << 3;
pub const CS_MODE_RISCV_A: u32 = 1 << 9;
pub const CS_MODE_RISCV_ZBA: u32 = 1 << 14;
pub const CS_MODE_RISCV_ZBB: u32 = 1 << 15;
pub const CS_MODE_RISCV_ZBC: u32 = 1 << 16;
pub const CS_MODE_RISCV_ZBS: u32 = 1 << 20;

const CS_OPT_DETAIL: u32 = 2;

/// `cs_insn` of Capstone 5.
#[repr(C)]
pub struct Insn5 {
    pub id: u32,
    pub address: u64,
    pub size: u16,
    pub bytes: [u8; 24],
    pub mnemonic: [u8; 32],
    pub op_str: [u8; 160],
    pub detail: *mut c_void,
}

/// `cs_insn` of Capstone 6, which adds `alias_id` and three boolean flags.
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

/// Loaded Capstone library handle plus resolved function pointers.
#[derive(Clone)]
pub struct CapstoneLib {
    _library: Library,
    major: i32,
    minor: i32,
    opt_on: usize,
    mnemonic_off: usize,
    op_str_off: usize,
    illegal_off: Option<usize>,
    open: Open,
    option: Option_,
    malloc: Malloc,
    iter: Iter,
    free: Free,
    close: Close,
    support: Support,
}

impl CapstoneLib {
    pub fn load(path: &Path) -> Result<Self, String> {
        let library = Library::open(path)?;
        // SAFETY: Capstone C API signatures.
        unsafe {
            let version = std::mem::transmute::<*mut c_void, Version>(library.symbol("cs_version")?);
            let (mut major, mut minor) = (0, 0);
            version(&mut major, &mut minor);
            let (opt_on, mnemonic_off, op_str_off, illegal_off) = match major {
                5 => (3usize, offset_of!(Insn5, mnemonic), offset_of!(Insn5, op_str), None),
                6 => (
                    1usize,
                    offset_of!(Insn6, mnemonic),
                    offset_of!(Insn6, op_str),
                    Some(offset_of!(Insn6, illegal)),
                ),
                _ => return Err(format!("Capstone {major}.{minor} is not supported")),
            };
            Ok(Self {
                open: std::mem::transmute::<*mut c_void, Open>(library.symbol("cs_open")?),
                option: std::mem::transmute::<*mut c_void, Option_>(library.symbol("cs_option")?),
                malloc: std::mem::transmute::<*mut c_void, Malloc>(library.symbol("cs_malloc")?),
                iter: std::mem::transmute::<*mut c_void, Iter>(library.symbol("cs_disasm_iter")?),
                free: std::mem::transmute::<*mut c_void, Free>(library.symbol("cs_free")?),
                close: std::mem::transmute::<*mut c_void, Close>(library.symbol("cs_close")?),
                support: std::mem::transmute::<*mut c_void, Support>(library.symbol("cs_support")?),
                _library: library,
                major,
                minor,
                opt_on,
                mnemonic_off,
                op_str_off,
                illegal_off,
            })
        }
    }

    pub fn version(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }

    pub fn supports(&self, arch: u32) -> bool {
        // SAFETY: cs_support accepts a cs_arch enum value.
        unsafe { (self.support)(arch as i32) }
    }

    pub fn open(&self, arch: u32, mode: u32, detail: bool) -> Result<Capstone, String> {
        if !self.supports(arch) {
            return Err(format!("Capstone {} lacks arch {arch}", self.version()));
        }
        // SAFETY: handle and insn come from cs_open / cs_malloc.
        unsafe {
            let mut handle = 0usize;
            let rc = (self.open)(arch, mode, &mut handle);
            if rc != 0 {
                return Err(format!(
                    "cs_open(arch={arch}, mode={mode:#x}) failed with err={rc}"
                ));
            }
            if detail {
                let rc = (self.option)(handle, CS_OPT_DETAIL, self.opt_on);
                if rc != 0 {
                    (self.close)(&mut handle);
                    return Err(format!("cs_option(DETAIL, ON) failed with err={rc}"));
                }
            }
            let insn = (self.malloc)(handle);
            if insn.is_null() {
                (self.close)(&mut handle);
                return Err("cs_malloc failed".into());
            }
            Ok(Capstone {
                handle,
                insn,
                mnemonic_off: self.mnemonic_off,
                op_str_off: self.op_str_off,
                illegal_off: self.illegal_off,
                iter: self.iter,
                free: self.free,
                close: self.close,
            })
        }
    }
}

/// One configured Capstone handle with a single reusable `cs_insn`.
pub struct Capstone {
    handle: usize,
    insn: *mut c_void,
    mnemonic_off: usize,
    op_str_off: usize,
    illegal_off: Option<usize>,
    iter: Iter,
    free: Free,
    close: Close,
}

impl Capstone {
    /// Disassemble one instruction at the front of `bytes` with address `ip`.
    /// Returns consumed byte length, or `0` on failure.
    #[inline]
    pub fn next(&mut self, bytes: &[u8], ip: u64) -> usize {
        let mut code = bytes.as_ptr();
        let mut size = bytes.len();
        let mut address = ip;
        // SAFETY: `code`/`size` describe `bytes`, and `handle`/`insn` are live.
        let ok = unsafe { (self.iter)(self.handle, &mut code, &mut size, &mut address, self.insn) };
        if ok { bytes.len() - size } else { 0 }
    }

    /// Disassemble one instruction during filtering/preflight, clearing
    /// `cs_insn.illegal` first because Capstone 6.0.0-Alpha11 leaves it
    /// uninitialized for some architectures (e.g. MIPS and PowerPC).
    pub fn next_checked(&mut self, bytes: &[u8], ip: u64) -> (usize, bool) {
        if let Some(off) = self.illegal_off {
            // SAFETY: `insn` matches the loaded Capstone 6 layout.
            unsafe { self.insn.cast::<u8>().add(off).write(0) };
        }
        let n = self.next(bytes, ip);
        (n, self.is_illegal())
    }

    #[inline]
    pub fn is_illegal(&self) -> bool {
        match self.illegal_off {
            // SAFETY: `insn` matches the loaded Capstone layout.
            Some(off) => unsafe { self.insn.cast::<u8>().add(off).read() != 0 },
            None => false,
        }
    }

    /// Instruction id, first mnemonic byte, and first operand byte.
    #[inline]
    pub fn key(&self) -> (u32, u8, u8) {
        // SAFETY: `insn` was allocated by `cs_malloc` for this handle's layout.
        unsafe {
            let p = self.insn.cast::<u8>();
            (
                p.cast::<u32>().read(),
                p.add(self.mnemonic_off).read(),
                p.add(self.op_str_off).read(),
            )
        }
    }

    #[allow(dead_code)]
    pub fn text(&self) -> String {
        // SAFETY: `mnemonic` (32 B) and `op_str` (160 B) are NUL-terminated C strings.
        unsafe {
            let p = self.insn.cast::<u8>();
            let mnem = std::ffi::CStr::from_ptr(p.add(self.mnemonic_off).cast())
                .to_string_lossy();
            let ops = std::ffi::CStr::from_ptr(p.add(self.op_str_off).cast())
                .to_string_lossy();
            if ops.is_empty() {
                mnem.into_owned()
            } else {
                format!("{mnem} {ops}")
            }
        }
    }
}

impl Drop for Capstone {
    fn drop(&mut self) {
        // SAFETY: allocated by cs_malloc/cs_open, freed once.
        unsafe {
            (self.free)(self.insn, 1);
            (self.close)(&mut self.handle);
        }
    }
}
