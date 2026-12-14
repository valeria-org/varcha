//! Intel XED decoder oracle. The shared library of a local XED kit
//! (`xed.dll` on Windows, `libxed.so` on Linux) is loaded at run time with
//! LoadLibraryW and GetProcAddress or dlopen and dlsym, as llvm.rs loads
//! LLVM-C: no import library, bindings crate or build step, and no product
//! crate sees XED. All unsafe code of this oracle is in this module.
//!
//! The configuration follows backends/x86/XED-INVENTORY.md: machine modes
//! LEGACY_16, LEGACY_32 and LONG_64 with stack address widths of 16, 32
//! and 64 bits, and the feature set of chip ALL. XED derives its readings
//! of dual encodings from that feature set. Varcha's presets take the other
//! reading of two of them, so `DIALECT` removes their ISA sets from ALL
//! (see fuzz/README.md, XED oracle).
//!
//! XED's header defines `xed_decoded_inst_t` and reads the decoded length
//! and the instruction template through inline functions that the library
//! does not export. The offsets below follow the kit's generated headers
//! (xed-operand-storage.h, xed-decoded-inst.h and xed-inst.h of kit
//! v2026.11.29). They are checked against known decodes when the library
//! is loaded, so a build with another layout fails instead of returning
//! wrong data.
use crate::oracle::Verdict;
use std::ffi::{CStr, CString, c_char, c_void};
use std::path::PathBuf;
use std::sync::OnceLock;

/// `sizeof(xed_decoded_inst_t)`: 184 bytes of operand storage, five
/// encoder order bytes, their count, the length, then three pointers.
const DECODED_INST_SIZE: usize = 216;
/// `offsetof(xed_decoded_inst_t, _decoded_length)`.
const LENGTH_OFFSET: usize = 190;
/// `offsetof(xed_decoded_inst_t, _inst)`.
const INST_OFFSET: usize = 192;
/// `sizeof(xed_inst_t)` and `offsetof(xed_inst_t, _iform_enum)`.
const INST_SIZE: usize = 12;
const IFORM_OFFSET: usize = 6;
/// `XED_MAX_INST_TABLE_NODES`.
const TABLE_NODES: usize = 11268;
/// `XED_FEATURE_VECTOR_MAX` is 5. The buffer leaves room for a larger build.
const FEATURE_WORDS: usize = 16;

/// ISA sets removed from chip ALL so that XED reads dual encodings as
/// Varcha's presets do. With MPX, XED's decoder reads F2/F3 0F 1A/1B as
/// BND instructions; Varcha's presets do not enable MPX and read them as
/// hint NOPs. With PPRO_UD0_SHORT, XED reads 0F FF as a two-byte UD0;
/// Varcha reads UD0 with a ModRM byte, as the SDM's `0F FF /r`.
pub const DIALECT: &[&str] = &["MPX", "PPRO_UD0_SHORT"];

const XED_ERROR_NONE: i32 = 0;
const XED_ERROR_BUFFER_TOO_SHORT: i32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct State {
    mmode: i32,
    stack_addr_width: i32,
}

/// Storage for one `xed_decoded_inst_t`, with headroom.
#[repr(C, align(16))]
struct Raw([u8; 512]);

#[repr(C, align(8))]
#[derive(Clone)]
struct Features([u64; FEATURE_WORDS]);

type Init = unsafe extern "C" fn();
type ZeroSetMode = unsafe extern "C" fn(*mut c_void, *const State);
type Decode = unsafe extern "C" fn(*mut c_void, *const u8, u32, *mut c_void) -> i32;
type ChipFeatures = unsafe extern "C" fn(*mut c_void, i32);
type ModifyFeatures = unsafe extern "C" fn(*mut c_void, i32, u32);
type FromStr = unsafe extern "C" fn(*const c_char) -> i32;
type ToStr = unsafe extern "C" fn(i32) -> *const c_char;
type GetIclass = unsafe extern "C" fn(*const c_void) -> i32;
type Format = unsafe extern "C" fn(
    i32,
    *const c_void,
    *mut c_char,
    i32,
    u64,
    *mut c_void,
    *mut c_void,
) -> u32;
type TableBase = unsafe extern "C" fn() -> *const u8;
type Version = unsafe extern "C" fn() -> *const c_char;
type IformTo = unsafe extern "C" fn(i32) -> i32;

/// Run-time library loading. The library is never unloaded.
#[cfg(windows)]
mod dl {
    use std::ffi::{CStr, c_char, c_void};
    use std::path::Path;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    pub unsafe fn open(path: &Path) -> Result<*mut c_void, String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(format!("LoadLibraryW failed for {}", path.display()));
        }
        Ok(module)
    }

    pub unsafe fn symbol(module: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { GetProcAddress(module, name.as_ptr()) }
    }
}

/// Run-time library loading. The library is never unloaded.
#[cfg(unix)]
mod dl {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const RTLD_NOW: i32 = 2;

    unsafe extern "C" {
        fn dlopen(file: *const c_char, mode: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub unsafe fn open(path: &Path) -> Result<*mut c_void, String> {
        let name = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("NUL in library path {}", path.display()))?;
        let module = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        if module.is_null() {
            let e = unsafe { dlerror() };
            let why = if e.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
            };
            return Err(format!("dlopen failed for {}: {why}", path.display()));
        }
        Ok(module)
    }

    pub unsafe fn symbol(module: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { dlsym(module, name.as_ptr()) }
    }
}

struct Api {
    zero_set_mode: ZeroSetMode,
    decode: Decode,
    chip_features: ChipFeatures,
    modify_features: ModifyFeatures,
    isa_set_from_str: FromStr,
    error_str: ToStr,
    iclass_str: ToStr,
    iform_str: ToStr,
    isa_set_str: ToStr,
    iform_isa_set: IformTo,
    get_iclass: GetIclass,
    format: Format,
    table: *const u8,
    version: String,
    chip_all: i32,
    syntax_intel: i32,
    /// LEGACY_16, LEGACY_32, LONG_64.
    modes: [i32; 3],
}
// Function pointers into, and a table base inside, a library that stays loaded.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Result<&'static Api, String>> = OnceLock::new();
static DLL: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Select the XED library (None disables the oracle). Call once before
/// the first `Xed::new`.
pub fn set_dll(path: Option<PathBuf>) {
    let _ = DLL.set(path);
}

/// The kit built from source on this host (backends/x86/XED-INVENTORY.md
/// on Windows, fuzz/README.md on Linux), under the `target/` directory of
/// one of `checkouts` or, on Windows, at its fixed location.
pub fn default_dll(checkouts: &[PathBuf]) -> Option<PathBuf> {
    #[cfg(windows)]
    const KIT: &str = "target/wip-x86scope27/xed/obj/wkit/bin/xed.dll";
    #[cfg(unix)]
    const KIT: &str = "target/xed-linux/kit/lib/libxed.so";
    let fixed: &[&str] = if cfg!(windows) {
        &["D:/binsnake/disassemblers/varcha"]
    } else {
        &[]
    };
    checkouts
        .iter()
        .cloned()
        .chain(fixed.iter().map(PathBuf::from))
        .map(|c| c.join(KIT))
        .find(|p| p.is_file())
}

pub fn enabled() -> bool {
    DLL.get().is_some_and(Option::is_some)
}

/// Load the selected library now, so that a run fails before it starts.
pub fn check() -> Result<(), String> {
    if enabled() { api().map(|_| ()) } else { Ok(()) }
}

/// Library path and XED version, for summaries.
pub fn describe() -> String {
    match (DLL.get().cloned().flatten(), api()) {
        (Some(p), Ok(a)) => format!("{} ({})", a.version, p.display()),
        (Some(p), Err(e)) => format!("unavailable: {e} ({})", p.display()),
        (None, _) => "disabled".into(),
    }
}

fn api() -> Result<&'static Api, String> {
    API.get_or_init(|| unsafe { load() }).clone()
}

/// A NUL-terminated string from XED's static tables.
unsafe fn c_text(p: *const c_char) -> &'static str {
    if p.is_null() {
        return "";
    }
    unsafe { CStr::from_ptr(p) }.to_str().unwrap_or("?")
}

unsafe fn load() -> Result<&'static Api, String> {
    let path = DLL.get().cloned().flatten().ok_or("XED oracle disabled")?;
    let module = unsafe { dl::open(&path) }?;
    let sym = |name: &str| -> Result<*mut c_void, String> {
        let c = CString::new(name).unwrap();
        let p = unsafe { dl::symbol(module, &c) };
        if p.is_null() {
            Err(format!("{name} missing from {}", path.display()))
        } else {
            Ok(p)
        }
    };
    macro_rules! f {
        ($t:ty, $name:literal) => {
            unsafe { std::mem::transmute::<*mut c_void, $t>(sym($name)?) }
        };
    }
    let init = f!(Init, "xed_tables_init");
    unsafe { init() };
    let chip_from_str = f!(FromStr, "str2xed_chip_enum_t");
    let syntax_from_str = f!(FromStr, "str2xed_syntax_enum_t");
    let mode_from_str = f!(FromStr, "str2xed_machine_mode_enum_t");
    let table_base = f!(TableBase, "xed_inst_table_base");
    let version = f!(Version, "xed_get_version");
    let cstr = |s: &str| CString::new(s).unwrap();
    let api = Api {
        zero_set_mode: f!(ZeroSetMode, "xed_decoded_inst_zero_set_mode"),
        decode: f!(Decode, "xed_decode_with_features"),
        chip_features: f!(ChipFeatures, "xed_get_chip_features"),
        modify_features: f!(ModifyFeatures, "xed_modify_chip_features"),
        isa_set_from_str: f!(FromStr, "str2xed_isa_set_enum_t"),
        error_str: f!(ToStr, "xed_error_enum_t2str"),
        iclass_str: f!(ToStr, "xed_iclass_enum_t2str"),
        iform_str: f!(ToStr, "xed_iform_enum_t2str"),
        isa_set_str: f!(ToStr, "xed_isa_set_enum_t2str"),
        iform_isa_set: f!(IformTo, "xed_iform_to_isa_set"),
        get_iclass: f!(GetIclass, "xed_operand_values_get_iclass"),
        format: f!(Format, "xed_format_context"),
        table: unsafe { table_base() },
        version: unsafe { c_text(version()) }.to_string(),
        chip_all: unsafe { chip_from_str(cstr("ALL").as_ptr()) },
        syntax_intel: unsafe { syntax_from_str(cstr("INTEL").as_ptr()) },
        modes: ["LEGACY_16", "LEGACY_32", "LONG_64"]
            .map(|m| unsafe { mode_from_str(cstr(m).as_ptr()) }),
    };
    if api.table.is_null() || api.chip_all == 0 || api.syntax_intel == 0 || api.modes.contains(&0) {
        return Err(format!("{}: enumeration lookup failed", path.display()));
    }
    // The library is never unloaded, so its API table lives as long.
    let api: &'static Api = Box::leak(Box::new(api));
    self_test(api).map_err(|e| format!("{}: layout check failed: {e}", path.display()))?;
    Ok(api)
}

/// Known decodes that exercise the length, template, chip features and
/// formatter offsets used here.
fn self_test(api: &'static Api) -> Result<(), String> {
    let x = Xed::with_api(api, 64, &[])?;
    let cases: &[(&[u8], usize, &str, &str)] = &[
        (&[0x90], 1, "NOP", "nop"),
        (&[0x48, 0x8b, 0x05, 1, 2, 3, 4, 0xc3], 7, "MOV", "mov"),
        // LZCNT rather than BSR shows that the ALL feature set reached XED.
        (&[0xf3, 0x0f, 0xbd, 0xc0], 4, "LZCNT", "lzcnt eax, eax"),
        (
            &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1, 0x90],
            6,
            "VADDPS",
            "vaddps",
        ),
    ];
    for &(bytes, len, iclass, prefix) in cases {
        let d = x.decode(bytes, Some(0x1000));
        let ok = d.verdict == Verdict::Len(len)
            && d.iclass == iclass
            && d.iform.starts_with(iclass)
            && d.text.as_deref().is_some_and(|t| t.starts_with(prefix));
        if !ok {
            return Err(format!(
                "{bytes:02x?}: {:?} {} {} {:?}",
                d.verdict, d.iclass, d.iform, d.text
            ));
        }
    }
    let short = x.decode(&[0x48, 0x8b], None);
    if short.verdict != Verdict::Short {
        return Err(format!("truncated input: {:?}", short.verdict));
    }
    Ok(())
}

/// XED's result for the first instruction of a buffer.
#[derive(Clone, Debug)]
pub struct Decoded {
    pub verdict: Verdict,
    /// `xed_error_enum_t` name, `NONE` on success.
    pub error: &'static str,
    /// ILD length and template, also for a rejection after the length
    /// decode (for example `BAD_LOCK_PREFIX`).
    pub ild_len: Option<usize>,
    pub iclass: &'static str,
    pub iform: &'static str,
    pub isa_set: &'static str,
    /// Decoder table slot, as tools/xed_inventory.c reports it.
    pub slot: Option<usize>,
    /// Intel listing at the requested address.
    pub text: Option<String>,
}

impl Decoded {
    pub fn tag(&self) -> String {
        match self.verdict {
            Verdict::Len(_) => format!(
                "{} {} {} slot {}",
                self.verdict.tag(),
                self.iform,
                self.isa_set,
                self.slot.unwrap_or(0)
            ),
            _ => format!(
                "{} {}{}",
                self.verdict.tag(),
                self.error,
                if self.iform.is_empty() {
                    String::new()
                } else {
                    format!(" (ild {:?} {})", self.ild_len, self.iform)
                }
            ),
        }
    }
}

/// One XED decoder configuration for one machine mode. Not shared between
/// threads (each worker builds its own).
pub struct Xed {
    api: &'static Api,
    state: State,
    features: Features,
}

impl Xed {
    /// Chip ALL without the `DIALECT` ISA sets in the machine mode of
    /// `mode` (16, 32 or 64).
    pub fn new(mode: u32) -> Result<Self, String> {
        Self::with_api(api()?, mode, DIALECT)
    }

    fn with_api(api: &'static Api, mode: u32, removed: &[&str]) -> Result<Self, String> {
        let (mmode, width) = match mode {
            16 => (api.modes[0], 2),
            32 => (api.modes[1], 4),
            _ => (api.modes[2], 8),
        };
        let mut features = Features([0; FEATURE_WORDS]);
        unsafe { (api.chip_features)(features.0.as_mut_ptr().cast(), api.chip_all) };
        for name in removed {
            let c = CString::new(*name).unwrap();
            let isa = unsafe { (api.isa_set_from_str)(c.as_ptr()) };
            if isa == 0 {
                return Err(format!("unknown XED ISA set {name}"));
            }
            unsafe { (api.modify_features)(features.0.as_mut_ptr().cast(), isa, 0) };
        }
        Ok(Self {
            api,
            state: State {
                mmode,
                stack_addr_width: width,
            },
            features,
        })
    }

    /// Decode the first instruction of `bytes`. With `ip`, also format the
    /// Intel listing at that address.
    pub fn decode(&self, bytes: &[u8], ip: Option<u64>) -> Decoded {
        let api = self.api;
        let mut raw = Raw([0; 512]);
        let mut features = self.features.clone();
        let p: *mut c_void = raw.0.as_mut_ptr().cast();
        let pad = [0u8; 1];
        let input = if bytes.is_empty() {
            pad.as_ptr()
        } else {
            bytes.as_ptr()
        };
        let n = bytes.len().min(u32::MAX as usize) as u32;
        let error = unsafe {
            (api.zero_set_mode)(p, &self.state);
            (api.decode)(p, input, n, features.0.as_mut_ptr().cast())
        };
        debug_assert!(DECODED_INST_SIZE <= raw.0.len());
        let inst = usize::from_le_bytes(raw.0[INST_OFFSET..INST_OFFSET + 8].try_into().unwrap())
            as *const u8;
        let base = api.table as usize;
        let slot = (inst as usize)
            .checked_sub(base)
            .filter(|d| d % INST_SIZE == 0 && d / INST_SIZE < TABLE_NODES && !inst.is_null())
            .map(|d| d / INST_SIZE);
        let iform_id = slot.map(|_| {
            let at = inst.wrapping_add(IFORM_OFFSET);
            // In bounds: the slot index was checked against the table size.
            i32::from(u16::from_le_bytes(unsafe { [*at, *at.wrapping_add(1)] }))
        });
        let len = usize::from(raw.0[LENGTH_OFFSET]);
        let iform = iform_id.map_or("", |f| unsafe { c_text((api.iform_str)(f)) });
        let iclass = if slot.is_some() {
            unsafe { c_text((api.iclass_str)((api.get_iclass)(p))) }
        } else {
            ""
        };
        let isa_set = iform_id.map_or("", |f| unsafe {
            c_text((api.isa_set_str)((api.iform_isa_set)(f)))
        });
        let verdict = match error {
            XED_ERROR_NONE if len > 0 => Verdict::Len(len),
            XED_ERROR_BUFFER_TOO_SHORT => Verdict::Short,
            _ => Verdict::Reject,
        };
        let text = match (verdict, ip) {
            (Verdict::Len(_), Some(ip)) => {
                let mut buf = [0 as c_char; 1024];
                let ok = unsafe {
                    (api.format)(
                        api.syntax_intel,
                        p,
                        buf.as_mut_ptr(),
                        buf.len() as i32,
                        ip,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                (ok != 0).then(|| {
                    unsafe { CStr::from_ptr(buf.as_ptr()) }
                        .to_string_lossy()
                        .trim()
                        .to_string()
                })
            }
            _ => None,
        };
        Decoded {
            verdict,
            error: unsafe { c_text((api.error_str)(error)) },
            ild_len: (len > 0).then_some(len),
            iclass,
            iform,
            isa_set,
            slot,
            text,
        }
    }
}
