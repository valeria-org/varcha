//! LLVM MC oracles: the in-process LLVM-C disassembler (loaded at run time
//! with LoadLibraryW/GetProcAddress on Windows and dlopen/dlsym on Linux,
//! no import library or bindings crate) and the `llvm-mc` assembler for
//! listing round trips (batched, one process per batch, object output
//! parsed from ELF).
use std::collections::BTreeMap;
use std::ffi::{CString, c_char, c_void};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use crate::cpu;

type CreateCpuFeatures = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
    i32,
    *const c_void,
    *const c_void,
) -> *mut c_void;
type SetOptions = unsafe extern "C" fn(*mut c_void, u64) -> i32;
type DisasmInstruction =
    unsafe extern "C" fn(*mut c_void, *const u8, u64, u64, *mut c_char, usize) -> usize;
type Dispose = unsafe extern "C" fn(*mut c_void);
type Init = unsafe extern "C" fn();

/// The LLVM-C library of the LLVM 21 installation, and llvm-mc relative
/// to it (`find_llvm_mc`).
#[cfg(windows)]
pub const DEFAULT_DLL: &str = "C:/LLVM21/bin/LLVM-C.dll";
#[cfg(unix)]
pub const DEFAULT_DLL: &str = "/usr/lib/llvm-21/lib/libLLVM.so.21.1";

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
    create: CreateCpuFeatures,
    options: SetOptions,
    disasm: DisasmInstruction,
    dispose: Dispose,
}
// The function pointers are plain code addresses in a library that stays loaded.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Result<Api, String>> = OnceLock::new();
static DLL: OnceLock<PathBuf> = OnceLock::new();

static TMP: OnceLock<PathBuf> = OnceLock::new();

pub fn set_dll(path: PathBuf) {
    let _ = DLL.set(path);
}

/// Directory for llvm-mc batch files (under the run's output directory).
pub fn set_tmp(dir: PathBuf) {
    let _ = TMP.set(dir);
}

/// An assembler for one-off checks (minimisation and replay).
pub fn scratch_assembler(tag: &str) -> Assembler {
    let dll = DLL
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DLL));
    let dir = TMP.get().cloned().unwrap_or_else(std::env::temp_dir);
    Assembler::new(find_llvm_mc(&dll), dir, tag.to_string())
}

fn api() -> Result<&'static Api, String> {
    API.get_or_init(|| unsafe { load() })
        .as_ref()
        .map_err(Clone::clone)
}

unsafe fn load() -> Result<Api, String> {
    let path = DLL
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DLL));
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
    for arch in ["X86", "AArch64", "ARM", "RISCV", "Mips", "PowerPC"] {
        for part in [
            "TargetInfo",
            "Target",
            "TargetMC",
            "AsmPrinter",
            "Disassembler",
        ] {
            let f: Init =
                unsafe { std::mem::transmute(sym(&format!("LLVMInitialize{arch}{part}"))?) };
            unsafe { f() };
        }
    }
    unsafe {
        Ok(Api {
            create: std::mem::transmute::<*mut c_void, CreateCpuFeatures>(sym(
                "LLVMCreateDisasmCPUFeatures",
            )?),
            options: std::mem::transmute::<*mut c_void, SetOptions>(sym("LLVMSetDisasmOptions")?),
            disasm: std::mem::transmute::<*mut c_void, DisasmInstruction>(sym(
                "LLVMDisasmInstruction",
            )?),
            dispose: std::mem::transmute::<*mut c_void, Dispose>(sym("LLVMDisasmDispose")?),
        })
    }
}

/// Which LLVM disassembler configuration to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Llvm {
    X86_64,
    I386,
    I8086,
    AArch64,
    Arm32,
    Thumb32,
    Riscv32,
    Riscv64,
    Mips32R2Le,
    Mips32R2Be,
    Mips32R2Fp64Le,
    Mips32R2Fp64Be,
    Mips32R6Le,
    Mips32R6Be,
    Mips64R2Le,
    Mips64R2Be,
    Mips64R6Le,
    Mips64R6Be,
    MicroMips32Le,
    MicroMips32Be,
    MicroMips32Fp64Le,
    MicroMips32Fp64Be,
    MicroMips32R6Le,
    MicroMips32R6Be,
    Ppc32Be,
    Ppc32Le,
    Ppc64Be,
    Ppc64Le,
    Power10Be,
    Power10Le,
}

/// Target features passed to LLVM for A32 and T32 (Armv8.9-A plus media,
/// crypto, FP16, dot-product, BF16, I8MM, FP16FML and RAS).
pub const ARM32_ATTRS: &str = "+neon,+crypto,+crc,+fullfp16,+dotprod,+bf16,+i8mm,+fp16fml,+ras";
/// Target features passed to LLVM for RV32 matching `riscv::ext::MASK`.
pub const RISCV32_ATTRS: &str = "+m,+a,+f,+d,+q,+c,+zicsr,+zifencei,+zca,+zcf,+zcd,+zcb,+zba,+zbb,+zbc,+zbs,+zicond,+zawrs,+zfh,+zfa,+zbkb,+zbkc,+zbkx,+zknd,+zkne,+zknh,+zksed,+zksh";
/// Target features passed to LLVM for RV64 matching `riscv::ext::MASK & !ZCF`.
pub const RISCV64_ATTRS: &str = "+m,+a,+f,+d,+q,+c,+zicsr,+zifencei,+zca,+zcd,+zcb,+zba,+zbb,+zbc,+zbs,+zicond,+zawrs,+zfh,+zfa,+zbkb,+zbkc,+zbkx,+zknd,+zkne,+zknh,+zksed,+zksh";
/// Target features passed to LLVM for PPC32 (VMX + VSX + privileged + classic ISA 2.06 extras).
pub const PPC32_ATTRS: &str = "+altivec,+vsx,+isa-v206-instructions,+privileged,+isel,+cmpb,+ldbrx,+lfiwax,+fpcvt,+fprnd,+fcpsgn,+stfiwx,+fsqrt,+fre,+fres,+frsqrte,+frsqrtes,+icbt";
/// Target features passed to LLVM for PPC64 (classic through ISA 2.06 + privileged + vector).
pub const PPC64_ATTRS: &str = "+altivec,+vsx,+isa-v206-instructions,+privileged,+isel,+cmpb,+popcntd,+extdiv,+ldbrx,+lfiwax,+fpcvt,+fprnd,+fcpsgn,+stfiwx,+fsqrt,+fre,+fres,+frsqrte,+frsqrtes,+icbt,+bpermd";
/// Target features passed to LLVM for POWER10 (ISA 3.1 + prefixed + MMA + privileged).
pub const POWER10_ATTRS: &str = "+altivec,+vsx,+isa-v206-instructions,+isa-v207-instructions,+isa-v30-instructions,+isa-v31-instructions,+power8-vector,+power9-vector,+power10-vector,+prefix-instrs,+pcrelative-memops,+paired-vector-memops,+mma,+crypto,+quadword-atomics,+partword-atomics,+direct-move,+float128,+isel,+cmpb,+popcntd,+extdiv,+ldbrx,+lfiwax,+fpcvt,+fprnd,+fcpsgn,+stfiwx,+fsqrt,+fre,+fres,+frsqrte,+frsqrtes,+privileged,+icbt,+htm,+bpermd";

impl Llvm {
    pub fn triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::I386 => "i386-unknown-linux-gnu",
            // The environment component must be exactly "code16"; with
            // "linux-gnu-code16" LLVM parses environment "gnu-code16" and
            // silently disassembles 32-bit code.
            Self::I8086 => "i386-unknown-unknown-code16",
            Self::AArch64 => "aarch64-unknown-linux-gnu",
            Self::Arm32 => "armv8.9a-unknown-linux-gnueabihf",
            Self::Thumb32 => "thumbv8.9a-unknown-linux-gnueabihf",
            Self::Riscv32 => "riscv32-unknown-elf",
            Self::Riscv64 => "riscv64-unknown-elf",
            Self::Mips32R2Le
            | Self::Mips32R2Fp64Le
            | Self::Mips32R6Le
            | Self::MicroMips32Le
            | Self::MicroMips32Fp64Le
            | Self::MicroMips32R6Le => "mipsel-unknown-linux-gnu",
            Self::Mips32R2Be
            | Self::Mips32R2Fp64Be
            | Self::Mips32R6Be
            | Self::MicroMips32Be
            | Self::MicroMips32Fp64Be
            | Self::MicroMips32R6Be => "mips-unknown-linux-gnu",
            Self::Mips64R2Le | Self::Mips64R6Le => "mips64el-unknown-linux-gnu",
            Self::Mips64R2Be | Self::Mips64R6Be => "mips64-unknown-linux-gnu",
            Self::Ppc32Be => "powerpc-unknown-linux-gnu",
            Self::Ppc32Le => "powerpcle-unknown-linux-gnu",
            Self::Ppc64Be | Self::Power10Be => "powerpc64-unknown-linux-gnu",
            Self::Ppc64Le | Self::Power10Le => "powerpc64le-unknown-linux-gnu",
        }
    }
    pub fn cpu(self) -> &'static str {
        match self {
            Self::Mips32R2Le | Self::Mips32R2Be | Self::Mips32R2Fp64Le | Self::Mips32R2Fp64Be => {
                "mips32r2"
            }
            Self::Mips32R6Le | Self::Mips32R6Be | Self::MicroMips32R6Le | Self::MicroMips32R6Be => {
                "mips32r6"
            }
            Self::Mips64R2Le | Self::Mips64R2Be => "mips64r2",
            Self::Mips64R6Le | Self::Mips64R6Be => "mips64r6",
            Self::MicroMips32Le
            | Self::MicroMips32Be
            | Self::MicroMips32Fp64Le
            | Self::MicroMips32Fp64Be => "mips32r3",
            Self::Power10Be | Self::Power10Le => "pwr10",
            _ => "",
        }
    }
    pub fn features(self) -> &'static str {
        match self {
            Self::AArch64 => "+all",
            Self::Arm32 | Self::Thumb32 => ARM32_ATTRS,
            Self::Riscv32 => RISCV32_ATTRS,
            Self::Riscv64 => RISCV64_ATTRS,
            Self::Mips32R2Le
            | Self::Mips32R2Be
            | Self::Mips32R6Le
            | Self::Mips32R6Be
            | Self::Mips64R6Le
            | Self::Mips64R6Be => "+eva",
            Self::Mips32R2Fp64Le | Self::Mips32R2Fp64Be | Self::Mips64R2Le | Self::Mips64R2Be => {
                "+eva,+fp64"
            }
            Self::MicroMips32Le
            | Self::MicroMips32Be
            | Self::MicroMips32R6Le
            | Self::MicroMips32R6Be => "+micromips,+eva",
            Self::MicroMips32Fp64Le | Self::MicroMips32Fp64Be => "+micromips,+eva,+fp64",
            Self::Ppc32Be | Self::Ppc32Le => PPC32_ATTRS,
            Self::Ppc64Be | Self::Ppc64Le => PPC64_ATTRS,
            Self::Power10Be | Self::Power10Le => POWER10_ATTRS,
            _ => "",
        }
    }
    pub fn for_x86(mode: u32) -> Self {
        match mode {
            16 => Self::I8086,
            32 => Self::I386,
            _ => Self::X86_64,
        }
    }
}

/// One LLVM-C disassembler context. Contexts are not shared between threads.
pub struct Disasm {
    dc: *mut c_void,
    api: &'static Api,
}

impl Disasm {
    pub fn new(kind: Llvm) -> Result<Self, String> {
        Self::with_variant(kind, true)
    }

    /// `intel` selects Intel operand order for x86 (LLVM asm variant 1).
    pub fn with_variant(kind: Llvm, intel: bool) -> Result<Self, String> {
        let api = api()?;
        let triple = CString::new(kind.triple()).unwrap();
        let cpu = CString::new(kind.cpu()).unwrap();
        let features = CString::new(kind.features()).unwrap();
        let dc = unsafe {
            (api.create)(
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
            return Err(format!(
                "LLVMCreateDisasmCPUFeatures failed for {}",
                kind.triple()
            ));
        }
        if matches!(kind, Llvm::X86_64 | Llvm::I386 | Llvm::I8086) && intel {
            // Intel operand order makes reproducer notes easier to compare.
            unsafe { (api.options)(dc, 4) };
        }
        Ok(Self { dc, api })
    }

    /// Returns the consumed length and LLVM's text, or None when LLVM rejects.
    pub fn decode(&self, bytes: &[u8], pc: u64) -> Option<(usize, String)> {
        if bytes.is_empty() {
            // Guard empty slices (LLVM 21.1.8 RISCVDisassembler reads Bytes[0] before checking size).
            return None;
        }
        let mut text = [0 as c_char; 256];
        let mut copy = bytes.to_vec();
        let n = unsafe {
            (self.api.disasm)(
                self.dc,
                copy.as_mut_ptr(),
                copy.len() as u64,
                pc,
                text.as_mut_ptr(),
                text.len(),
            )
        };
        if n == 0 {
            return None;
        }
        let s = unsafe { std::ffi::CStr::from_ptr(text.as_ptr()) };
        Some((n, s.to_string_lossy().trim().replace('\t', " ")))
    }
}

impl Drop for Disasm {
    fn drop(&mut self) {
        unsafe { (self.api.dispose)(self.dc) };
    }
}

// ---------------------------------------------------------------------------
// llvm-mc assembly of Varcha listings
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsmDialect {
    Intel,
    Att,
    A64,
    A32,
    T32,
    Riscv32,
    Riscv64,
}

/// The outcome of assembling one line.
#[derive(Clone, Debug)]
pub enum Assembled {
    Bytes(Vec<u8>),
    Error(String),
    /// LLVM left a relocation inside the instruction. Not comparable.
    Relocated,
}

pub struct Assembler {
    pub exe: PathBuf,
    pub dir: PathBuf,
    pub tag: String,
    pub counter: u64,
    /// CPU seconds consumed by llvm-mc child processes.
    pub child_cpu: f64,
    pub invocations: u64,
}

impl Assembler {
    pub fn new(exe: PathBuf, dir: PathBuf, tag: String) -> Self {
        Self {
            exe,
            dir,
            tag,
            counter: 0,
            child_cpu: 0.0,
            invocations: 0,
        }
    }

    /// Assemble `lines` (one instruction each). Item `k` is labelled
    /// `fz{k}` so x86 listings can name a branch target relative to the
    /// start of their own instruction. Lines that LLVM rejects are retried
    /// without the failing ones so one error does not hide the others.
    pub fn assemble(&mut self, mode: u32, dialect: AsmDialect, lines: &[String]) -> Vec<Assembled> {
        let mut out: Vec<Option<Assembled>> = vec![None; lines.len()];
        let live: Vec<usize> = (0..lines.len()).collect();
        self.assemble_set(mode, dialect, lines, live, &mut out, 0);
        out.into_iter()
            .map(|o| o.unwrap_or_else(|| Assembled::Error("not assembled".into())))
            .collect()
    }

    /// Assemble `lines` for an arbitrary LLVM target configuration (MIPS and PowerPC).
    pub fn assemble_target(
        &mut self,
        triple: &str,
        cpu: &str,
        attrs: &str,
        preamble: &[String],
        lines: &[String],
    ) -> Vec<Assembled> {
        let mut out: Vec<Option<Assembled>> = vec![None; lines.len()];
        let live: Vec<usize> = (0..lines.len()).collect();
        self.assemble_target_set(triple, cpu, attrs, preamble, lines, live, &mut out, 0);
        out.into_iter()
            .map(|o| o.unwrap_or_else(|| Assembled::Error("not assembled".into())))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble_target_set(
        &mut self,
        triple: &str,
        cpu: &str,
        attrs: &str,
        preamble: &[String],
        lines: &[String],
        mut live: Vec<usize>,
        out: &mut [Option<Assembled>],
        depth: u32,
    ) {
        for _round in 0..256 {
            if live.is_empty() {
                return;
            }
            match self.run_target_once(triple, cpu, attrs, preamble, lines, &live) {
                Ok(result) => {
                    for (k, r) in result {
                        out[k] = Some(r);
                    }
                    return;
                }
                Err(Failure::Lines(bad)) => {
                    for (k, msg) in bad {
                        out[k] = Some(Assembled::Error(msg));
                    }
                    live.retain(|k| out[*k].is_none());
                }
                Err(Failure::Other(msg)) => {
                    if live.len() == 1 || depth > 40 {
                        for k in live.drain(..) {
                            out[k] = Some(Assembled::Error(msg.clone()));
                        }
                        return;
                    }
                    let right = live.split_off(live.len() / 2);
                    self.assemble_target_set(
                        triple,
                        cpu,
                        attrs,
                        preamble,
                        lines,
                        live,
                        out,
                        depth + 1,
                    );
                    self.assemble_target_set(
                        triple,
                        cpu,
                        attrs,
                        preamble,
                        lines,
                        right,
                        out,
                        depth + 1,
                    );
                    return;
                }
            }
        }
        for k in live {
            out[k] = Some(Assembled::Error("retry limit".into()));
        }
    }

    fn run_target_once(
        &mut self,
        triple: &str,
        cpu: &str,
        attrs: &str,
        preamble: &[String],
        lines: &[String],
        live: &[usize],
    ) -> Result<Vec<(usize, Assembled)>, Failure> {
        self.counter += 1;
        let stem = format!("{}-{}", self.tag, self.counter);
        let src = self.dir.join(format!("{stem}.s"));
        let obj = self.dir.join(format!("{stem}.o"));
        let mut text = String::new();
        let mut line_of = BTreeMap::new();
        let mut line = 1usize;
        let mut push = |text: &mut String, s: &str| {
            text.push_str(s);
            text.push('\n');
            line += 1;
            line - 1
        };
        for p in preamble {
            push(&mut text, p);
        }
        for &k in live {
            push(&mut text, &format!("fz{k}:"));
            let l = push(&mut text, &lines[k]);
            line_of.insert(l, k);
            push(&mut text, &format!("fe{k}:"));
        }
        std::fs::write(&src, &text).map_err(|e| Failure::Other(e.to_string()))?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg(format!("-triple={triple}"))
            .arg("-filetype=obj")
            .arg("-o")
            .arg(&obj)
            .stdin(Stdio::from(
                std::fs::File::open(&src).map_err(|e| Failure::Other(e.to_string()))?,
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if !cpu.is_empty() {
            cmd.arg(format!("-mcpu={cpu}"));
        }
        if !attrs.is_empty() {
            cmd.arg(format!("-mattr={attrs}"));
        }
        let child = cmd.spawn().map_err(|e| Failure::Other(e.to_string()))?;
        let (output, cpu_seconds) = cpu::wait_child(child).map_err(Failure::Other)?;
        self.child_cpu += cpu_seconds;
        self.invocations += 1;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let mut bad = Vec::new();
        for l in stderr.lines() {
            if let Some(rest) = l.strip_prefix("<stdin>:") {
                let mut parts = rest.splitn(3, ':');
                let n: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let _col = parts.next();
                let msg = parts.next().unwrap_or("").trim();
                if msg.starts_with("error:") {
                    if let Some(&k) = line_of.get(&n) {
                        bad.push((k, msg.trim_start_matches("error:").trim().to_string()));
                    } else {
                        let _ = std::fs::remove_file(&src);
                        let _ = std::fs::remove_file(&obj);
                        return Err(Failure::Other(format!("unmapped error line {n}: {msg}")));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&src);
        if !bad.is_empty() {
            let _ = std::fs::remove_file(&obj);
            bad.sort();
            bad.dedup_by_key(|b| b.0);
            return Err(Failure::Lines(bad));
        }
        if !output.status.success() {
            let _ = std::fs::remove_file(&obj);
            let first = stderr.lines().next().unwrap_or("");
            let msg = first.split("error: ").nth(1).unwrap_or(first);
            return Err(Failure::Other(msg.trim().to_string()));
        }
        let data = std::fs::read(&obj).map_err(|e| Failure::Other(e.to_string()))?;
        let _ = std::fs::remove_file(&obj);
        let elf = Elf::parse(&data).map_err(Failure::Other)?;
        let mut result = Vec::new();
        for &k in live {
            let start = elf.symbols.get(&format!("fz{k}"));
            let end = elf.symbols.get(&format!("fe{k}"));
            let r = match (start, end) {
                (Some(&s), Some(&e)) if s <= e && e as usize <= elf.text.len() => {
                    if elf.relocs.iter().any(|&r| r >= s && r < e) {
                        Assembled::Relocated
                    } else {
                        Assembled::Bytes(elf.text[s as usize..e as usize].to_vec())
                    }
                }
                _ => Assembled::Error("label missing from object".into()),
            };
            result.push((k, r));
        }
        Ok(result)
    }

    /// Assemble `live`, dropping lines LLVM attributes errors to and
    /// retrying the rest. An error without a line (for example a fixup
    /// that overflows during layout) is located by bisection.
    fn assemble_set(
        &mut self,
        mode: u32,
        dialect: AsmDialect,
        lines: &[String],
        mut live: Vec<usize>,
        out: &mut [Option<Assembled>],
        depth: u32,
    ) {
        for _round in 0..256 {
            if live.is_empty() {
                return;
            }
            match self.run_once(mode, dialect, lines, &live) {
                Ok(result) => {
                    for (k, r) in result {
                        out[k] = Some(r);
                    }
                    return;
                }
                Err(Failure::Lines(bad)) => {
                    for (k, msg) in bad {
                        out[k] = Some(Assembled::Error(msg));
                    }
                    live.retain(|k| out[*k].is_none());
                }
                Err(Failure::Other(msg)) => {
                    if live.len() == 1 || depth > 40 {
                        for k in live.drain(..) {
                            out[k] = Some(Assembled::Error(msg.clone()));
                        }
                        return;
                    }
                    let right = live.split_off(live.len() / 2);
                    self.assemble_set(mode, dialect, lines, live, out, depth + 1);
                    self.assemble_set(mode, dialect, lines, right, out, depth + 1);
                    return;
                }
            }
        }
        for k in live {
            out[k] = Some(Assembled::Error("retry limit".into()));
        }
    }

    fn run_once(
        &mut self,
        mode: u32,
        dialect: AsmDialect,
        lines: &[String],
        live: &[usize],
    ) -> Result<Vec<(usize, Assembled)>, Failure> {
        self.counter += 1;
        let stem = format!("{}-{}", self.tag, self.counter);
        let src = self.dir.join(format!("{stem}.s"));
        let obj = self.dir.join(format!("{stem}.o"));
        let mut text = String::new();
        let mut line_of = BTreeMap::new();
        let mut line = 1usize;
        let mut push = |text: &mut String, s: &str| {
            text.push_str(s);
            text.push('\n');
            line += 1;
            line - 1
        };
        match dialect {
            AsmDialect::Intel => {
                push(&mut text, ".intel_syntax noprefix");
            }
            AsmDialect::Att | AsmDialect::A64 => {}
            AsmDialect::A32 => {
                push(&mut text, ".syntax unified");
                push(&mut text, ".arm");
            }
            AsmDialect::T32 => {
                push(&mut text, ".syntax unified");
                push(&mut text, ".thumb");
            }
            AsmDialect::Riscv32 | AsmDialect::Riscv64 => {
                push(&mut text, ".option norelax");
            }
        }
        if mode == 16 && matches!(dialect, AsmDialect::Intel | AsmDialect::Att) {
            push(&mut text, ".code16");
        }
        for &k in live {
            if dialect == AsmDialect::T32 {
                // Keep every Thumb instruction at a 4-byte-aligned .text offset
                // (Align(PC, 4) == fz{k}, matching asm_ip == 0) while leaving
                // fe{k} immediately after the instruction so slicing excludes
                // alignment padding.
                push(&mut text, ".p2align 2");
            }
            push(&mut text, &format!("fz{k}:"));
            let l = if matches!(
                dialect,
                AsmDialect::A32 | AsmDialect::T32 | AsmDialect::Riscv32 | AsmDialect::Riscv64
            ) {
                let (rewritten, defs) = rewrite_arm32_labels(k, &lines[k]);
                for d in defs {
                    push(&mut text, &d);
                }
                push(&mut text, &rewritten)
            } else {
                push(&mut text, &lines[k])
            };
            line_of.insert(l, k);
            push(&mut text, &format!("fe{k}:"));
        }
        std::fs::write(&src, &text).map_err(|e| Failure::Other(e.to_string()))?;
        let triple = match (dialect, mode) {
            (AsmDialect::A64, _) => "aarch64-unknown-linux-gnu",
            (AsmDialect::A32, _) => "armv8.9a-unknown-linux-gnueabihf",
            (AsmDialect::T32, _) => "thumbv8.9a-unknown-linux-gnueabihf",
            (AsmDialect::Riscv32, _) => "riscv32-unknown-elf",
            (AsmDialect::Riscv64, _) => "riscv64-unknown-elf",
            (_, 64) => "x86_64-unknown-linux-gnu",
            _ => "i386-unknown-linux-gnu",
        };
        let mut cmd = Command::new(&self.exe);
        cmd.arg(format!("-triple={triple}"))
            .arg("-filetype=obj")
            .arg("-o")
            .arg(&obj)
            .stdin(Stdio::from(
                std::fs::File::open(&src).map_err(|e| Failure::Other(e.to_string()))?,
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match dialect {
            AsmDialect::A64 => {
                cmd.arg("-mattr=+all");
            }
            AsmDialect::A32 | AsmDialect::T32 => {
                cmd.arg(format!("-mattr={ARM32_ATTRS}"));
            }
            AsmDialect::Riscv32 => {
                cmd.arg(format!("-mattr={RISCV32_ATTRS}"));
            }
            AsmDialect::Riscv64 => {
                cmd.arg(format!("-mattr={RISCV64_ATTRS}"));
            }
            AsmDialect::Intel | AsmDialect::Att => {}
        }
        let child = cmd.spawn().map_err(|e| Failure::Other(e.to_string()))?;
        let (output, cpu_seconds) = cpu::wait_child(child).map_err(Failure::Other)?;
        self.child_cpu += cpu_seconds;
        self.invocations += 1;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let mut bad = Vec::new();
        for l in stderr.lines() {
            // "<stdin>:LINE:COL: error: message"
            if let Some(rest) = l.strip_prefix("<stdin>:") {
                let mut parts = rest.splitn(3, ':');
                let n: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let _col = parts.next();
                let msg = parts.next().unwrap_or("").trim();
                if msg.starts_with("error:") {
                    if let Some(&k) = line_of.get(&n) {
                        bad.push((k, msg.trim_start_matches("error:").trim().to_string()));
                    } else {
                        let _ = std::fs::remove_file(&src);
                        return Err(Failure::Other(format!("unmapped error line {n}: {msg}")));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&src);
        if !bad.is_empty() {
            let _ = std::fs::remove_file(&obj);
            bad.sort();
            bad.dedup_by_key(|b| b.0);
            return Err(Failure::Lines(bad));
        }
        if !output.status.success() {
            let _ = std::fs::remove_file(&obj);
            let first = stderr.lines().next().unwrap_or("");
            let msg = first.split("error: ").nth(1).unwrap_or(first);
            return Err(Failure::Other(msg.trim().to_string()));
        }
        let data = std::fs::read(&obj).map_err(|e| Failure::Other(e.to_string()))?;
        let _ = std::fs::remove_file(&obj);
        let elf = Elf::parse(&data).map_err(Failure::Other)?;
        let mut result = Vec::new();
        for &k in live {
            let start = elf.symbols.get(&format!("fz{k}"));
            let end = elf.symbols.get(&format!("fe{k}"));
            let r = match (start, end) {
                (Some(&s), Some(&e)) if s <= e && e as usize <= elf.text.len() => {
                    if elf.relocs.iter().any(|&r| r >= s && r < e) {
                        Assembled::Relocated
                    } else {
                        Assembled::Bytes(elf.text[s as usize..e as usize].to_vec())
                    }
                }
                _ => Assembled::Error("label missing from object".into()),
            };
            result.push((k, r));
        }
        Ok(result)
    }
}

/// LLVM's own verdict on an A64 word, from `llvm-mc -disassemble`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordStatus {
    Decoded,
    SoftFail,
    Invalid,
}

impl Assembler {
    /// Classify each word with `llvm-mc -disassemble -mattr=+all`, one
    /// word per line, so LLVM's SoftFail warning can be told apart from an
    /// invalid encoding (LLVM-C returns zero for both).
    pub fn a64_word_status(&mut self, words: &[Vec<u8>]) -> Result<Vec<WordStatus>, String> {
        self.counter += 1;
        let src = self
            .dir
            .join(format!("{}-{}-words.txt", self.tag, self.counter));
        let mut text = String::new();
        for w in words {
            for b in w {
                text.push_str(&format!("0x{b:02x} "));
            }
            text.push('\n');
        }
        std::fs::write(&src, &text).map_err(|e| e.to_string())?;
        let child = Command::new(&self.exe)
            .arg("-disassemble")
            .arg("-triple=aarch64-unknown-linux-gnu")
            .arg("-mattr=+all")
            .stdin(Stdio::from(
                std::fs::File::open(&src).map_err(|e| e.to_string())?,
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let (output, cpu_seconds) = cpu::wait_child(child)?;
        self.child_cpu += cpu_seconds;
        self.invocations += 1;
        let _ = std::fs::remove_file(&src);
        let mut status = vec![WordStatus::Decoded; words.len()];
        for l in String::from_utf8_lossy(&output.stderr).lines() {
            if let Some(rest) = l.strip_prefix("<stdin>:") {
                let n: usize = rest
                    .split(':')
                    .next()
                    .and_then(|x| x.parse().ok())
                    .unwrap_or(0);
                if n == 0 || n > words.len() {
                    continue;
                }
                if l.contains("potentially undefined instruction encoding") {
                    status[n - 1] = WordStatus::SoftFail;
                } else if l.contains("invalid instruction encoding") {
                    status[n - 1] = WordStatus::Invalid;
                }
            }
        }
        Ok(status)
    }
}

enum Failure {
    Lines(Vec<(usize, String)>),
    Other(String),
}

/// The .text bytes, symbol offsets and relocation offsets of an ELF object.
struct Elf {
    text: Vec<u8>,
    symbols: BTreeMap<String, u64>,
    relocs: Vec<u64>,
}

impl Elf {
    fn parse(d: &[u8]) -> Result<Self, String> {
        let bad = || "malformed ELF object".to_string();
        if d.len() < 52 || &d[..4] != b"\x7fELF" {
            return Err(bad());
        }
        let wide = d[4] == 2;
        let big = match d[5] {
            1 => false,
            2 => true,
            _ => return Err(bad()),
        };
        let u16_at = |o: usize| -> Result<u64, String> {
            let b: [u8; 2] = d.get(o..o + 2).ok_or_else(bad)?.try_into().unwrap();
            Ok((if big {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            }) as u64)
        };
        let u32_at = |o: usize| -> Result<u64, String> {
            let b: [u8; 4] = d.get(o..o + 4).ok_or_else(bad)?.try_into().unwrap();
            Ok((if big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }) as u64)
        };
        let u64_at = |o: usize| -> Result<u64, String> {
            let b: [u8; 8] = d.get(o..o + 8).ok_or_else(bad)?.try_into().unwrap();
            Ok(if big {
                u64::from_be_bytes(b)
            } else {
                u64::from_le_bytes(b)
            })
        };
        let word = |o: usize| if wide { u64_at(o) } else { u32_at(o) };
        let (shoff, shentsize, shnum, shstrndx) = if wide {
            (u64_at(0x28)?, u16_at(0x3a)?, u16_at(0x3c)?, u16_at(0x3e)?)
        } else {
            (u32_at(0x20)?, u16_at(0x2e)?, u16_at(0x30)?, u16_at(0x32)?)
        };
        struct Sh {
            name: u64,
            kind: u64,
            offset: u64,
            size: u64,
            link: u64,
            info: u64,
            entsize: u64,
        }
        let mut sections = Vec::new();
        for n in 0..shnum {
            let b = (shoff + n * shentsize) as usize;
            let sh = if wide {
                Sh {
                    name: u32_at(b)?,
                    kind: u32_at(b + 4)?,
                    offset: u64_at(b + 0x18)?,
                    size: u64_at(b + 0x20)?,
                    link: u32_at(b + 0x28)?,
                    info: u32_at(b + 0x2c)?,
                    entsize: u64_at(b + 0x38)?,
                }
            } else {
                Sh {
                    name: u32_at(b)?,
                    kind: u32_at(b + 4)?,
                    offset: u32_at(b + 0x10)?,
                    size: u32_at(b + 0x14)?,
                    link: u32_at(b + 0x18)?,
                    info: u32_at(b + 0x1c)?,
                    entsize: u32_at(b + 0x24)?,
                }
            };
            sections.push(sh);
        }
        let slice = |s: &Sh| -> Result<&[u8], String> {
            d.get(s.offset as usize..(s.offset + s.size) as usize)
                .ok_or_else(bad)
        };
        let strtab = slice(sections.get(shstrndx as usize).ok_or_else(bad)?)?;
        let cstr = |tab: &[u8], at: u64| -> String {
            let at = at as usize;
            let end = tab[at.min(tab.len())..]
                .iter()
                .position(|&b| b == 0)
                .map_or(tab.len(), |p| at + p);
            String::from_utf8_lossy(&tab[at.min(tab.len())..end]).to_string()
        };
        let mut text_index = None;
        for (n, s) in sections.iter().enumerate() {
            if cstr(strtab, s.name) == ".text" {
                text_index = Some(n);
            }
        }
        let text_index = text_index.ok_or("no .text")?;
        let text = slice(&sections[text_index])?.to_vec();
        let mut symbols = BTreeMap::new();
        let mut relocs = Vec::new();
        for s in &sections {
            match s.kind {
                2 => {
                    // SHT_SYMTAB
                    let names = slice(sections.get(s.link as usize).ok_or_else(bad)?)?;
                    let data = slice(s)?;
                    let n = s.size.checked_div(s.entsize).unwrap_or(0);
                    for e in 0..n {
                        let b = s.offset as usize + (e * s.entsize) as usize;
                        let (name, value, shndx) = if wide {
                            (u32_at(b)?, u64_at(b + 8)?, u16_at(b + 6)?)
                        } else {
                            (u32_at(b)?, u32_at(b + 4)?, u16_at(b + 14)?)
                        };
                        let _ = data;
                        if shndx as usize == text_index {
                            symbols.insert(cstr(names, name), value);
                        }
                    }
                }
                4 | 9 if s.info as usize == text_index => {
                    // SHT_RELA / SHT_REL against .text
                    let n = s.size.checked_div(s.entsize).unwrap_or(0);
                    for e in 0..n {
                        let b = s.offset as usize + (e * s.entsize) as usize;
                        relocs.push(word(b)?);
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            text,
            symbols,
            relocs,
        })
    }
}

/// LLVM 21 rejects `fz{k}+offset` expressions on Thumb conditional branches
/// and `cbz`/`cbnz`, and widens `b`/`adr`/`ldr` when given a label-plus-offset
/// operand directly. Defining `.equ ft{k}_{n}, fz{k}+offset` and naming
/// `ft{k}_{n}` preserves the exact relative fixup without widening or errors.
fn rewrite_arm32_labels(k: usize, line: &str) -> (String, Vec<String>) {
    let needle = format!("fz{k}");
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut defs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let at_word_start = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
        if at_word_start && line[i..].starts_with(&needle) {
            let mut j = i + needle.len();
            if j < bytes.len() && (bytes[j] == b'+' || bytes[j] == b'-') {
                let mut m = j + 1;
                if line[m..].starts_with("0x") || line[m..].starts_with("0X") {
                    m += 2;
                    while m < bytes.len() && bytes[m].is_ascii_hexdigit() {
                        m += 1;
                    }
                } else {
                    while m < bytes.len() && bytes[m].is_ascii_digit() {
                        m += 1;
                    }
                }
                if m > j + 1 && (m == bytes.len() || !bytes[m].is_ascii_alphanumeric()) {
                    j = m;
                }
            }
            if j == bytes.len() || !bytes[j].is_ascii_alphanumeric() && bytes[j] != b'_' {
                let sym = format!("ft{k}_{}", defs.len());
                defs.push(format!(".equ {sym}, {}", &line[i..j]));
                out.push_str(&sym);
                i = j;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, defs)
}

/// Render a Varcha listing for the assembler. x86 and A32/T32 branch
/// targets name the label of their own instruction plus the signed distance,
/// wrapped at the address width; A64 targets are already PC-relative because
/// the listing is decoded at address zero (LLVM reads a numeric A64 target
/// as an offset).
pub fn label_symbol(index: usize) -> String {
    format!("fz{index}")
}

/// llvm-mc of the same installation: next to `LLVM-C.dll` on Windows, and
/// `../bin/llvm-mc` from the library directory elsewhere (an LLVM install
/// keeps `libLLVM.so` in `lib` and the tools in `bin`). The path is joined
/// without resolving links, because a distribution's `lib/libLLVM.so.21.1`
/// may link to a shared library directory.
pub fn find_llvm_mc(dll: &Path) -> PathBuf {
    if cfg!(windows) {
        return dll.with_file_name("llvm-mc.exe");
    }
    match dll.parent().and_then(Path::parent) {
        Some(prefix) => prefix.join("bin").join("llvm-mc"),
        None => PathBuf::from("../bin/llvm-mc"),
    }
}
