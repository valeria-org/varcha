//! Reference decoders reduced to a common verdict.
use iced_x86::{Decoder, DecoderError, DecoderOptions, Formatter, IntelFormatter, Mnemonic};
use std::collections::HashSet;
use std::sync::OnceLock;
use yaxpeax_arch::LengthedInstruction;

/// What a decoder concluded about the first instruction of a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted with this length.
    Len(usize),
    /// Rejected the bytes as an instruction.
    Reject,
    /// Needs bytes beyond the end of the buffer.
    Short,
}

impl Verdict {
    pub fn accepted(self) -> Option<usize> {
        match self {
            Verdict::Len(n) => Some(n),
            _ => None,
        }
    }
    pub fn tag(self) -> String {
        match self {
            Verdict::Len(n) => format!("len{n}"),
            Verdict::Reject => "reject".into(),
            Verdict::Short => "short".into(),
        }
    }
}

pub fn iced(bitness: u32, bytes: &[u8], ip: u64, options: u32) -> Verdict {
    let mut d = Decoder::with_ip(bitness, bytes, ip, options);
    let i = d.decode();
    match d.last_error() {
        DecoderError::None => Verdict::Len(i.len()),
        DecoderError::NoMoreBytes => Verdict::Short,
        _ => Verdict::Reject,
    }
}

/// iced's lower-case mnemonic for an accepted first instruction.
pub fn iced_mnemonic(bitness: u32, bytes: &[u8], ip: u64, options: u32) -> Option<String> {
    let mut d = Decoder::with_ip(bitness, bytes, ip, options);
    let i = d.decode();
    (d.last_error() == DecoderError::None).then(|| format!("{:?}", i.mnemonic()).to_ascii_lowercase())
}

pub fn iced_text(bitness: u32, bytes: &[u8], ip: u64, options: u32) -> String {
    let mut d = Decoder::with_ip(bitness, bytes, ip, options);
    let i = d.decode();
    if d.last_error() != DecoderError::None {
        return format!("{:?}", d.last_error());
    }
    let mut s = String::new();
    IntelFormatter::new().format(&i, &mut s);
    format!("{s} ({:?})", i.code())
}

/// Lower-case names of every iced mnemonic. A Varcha mnemonic outside this
/// set names an operation iced 1.22 cannot represent at all.
pub fn iced_mnemonics() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        Mnemonic::values()
            .map(|m| format!("{m:?}").to_ascii_lowercase())
            .collect()
    })
}

pub const ICED_DEFAULT: u32 = DecoderOptions::NONE;

/// iced decoder options that select historical or vendor decodings which
/// Varcha's built-in presets enable by default (benchmarks/comparison/OPTIONS.md).
pub const ICED_DIALECTS: &[(&str, u32)] = &[
    ("cyrix", DecoderOptions::CYRIX),
    ("cyrix-smint-0f7e", DecoderOptions::CYRIX_SMINT_0F7E),
    ("cyrix-dmi", DecoderOptions::CYRIX_DMI),
    ("mpx", DecoderOptions::MPX),
    ("old-fpu", DecoderOptions::OLD_FPU),
    ("mov-tr", DecoderOptions::MOV_TR),
    ("umov", DecoderOptions::UMOV),
    ("xbts", DecoderOptions::XBTS),
    ("cmpxchg486a", DecoderOptions::CMPXCHG486A),
    ("loadall286", DecoderOptions::LOADALL286),
    ("loadall386", DecoderOptions::LOADALL386),
    ("cl1invmb", DecoderOptions::CL1INVMB),
    ("jmpe", DecoderOptions::JMPE),
    ("altinst", DecoderOptions::ALTINST),
    ("udbg", DecoderOptions::UDBG),
    ("pcommit", DecoderOptions::PCOMMIT),
    ("amd", DecoderOptions::AMD),
];
pub const ICED_NO_INVALID_CHECK: u32 = DecoderOptions::NO_INVALID_CHECK;

pub fn yaxpeax(mode: u32, bytes: &[u8]) -> (Verdict, String) {
    macro_rules! run {
        ($m:ident) => {{
            let d = yaxpeax_x86::$m::InstDecoder::default();
            match d.decode_slice(bytes) {
                Ok(i) => (Verdict::Len(i.len().to_const() as usize), i.to_string()),
                Err(yaxpeax_x86::$m::DecodeError::ExhaustedInput) => {
                    (Verdict::Short, "exhausted input".into())
                }
                Err(e) => (Verdict::Reject, format!("{e:?}")),
            }
        }};
    }
    match mode {
        64 => run!(long_mode),
        32 => run!(protected_mode),
        _ => run!(real_mode),
    }
}
