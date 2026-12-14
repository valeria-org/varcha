//! Frozen error-priority differential against the pinned fork. See TRUNCATION.md.
//! Inputs are data only. No sample is executed.
use iced::{Decoder, DecoderError, DecoderOptions as O};
use std::{fs, path::Path};
use varcha::{Error, Profile, Target, x86::*};

const LEGACY: &[usize] = &[2020, 2204, 2208, 2700, 2722];
const LONG: &[usize] = &[21, 22, 23, 24, 25, 26, 27, 28, 29, 30];
const MOV: &[usize] = &[22, 29, 30, 31, 37, 48, 49, 50, 51, 52, 53, 54, 64];

fn reference(mode: u32, bytes: &[u8], options: u32, expected: DecoderError) {
    let mut d = Decoder::new(mode, bytes, options);
    let i = d.decode();
    assert_eq!(d.last_error(), expected, "iced {mode} {bytes:02x?}");
    assert_eq!(i.is_invalid(), expected != DecoderError::None);
    assert_eq!(d.position(), bytes.len(), "iced {mode} {bytes:02x?}");
}

fn profile(mode: u32, flags: u64) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES)
        .with_extensions(ALL_EXTENSIONS)
        .with_extensions_hi(SYSTEM_EXTENSIONS | flags)
}

// Enable the instruction in a mode which has that shape. For a disabled
// x87 or historical form the positive control can use a different mode.
fn fixed_control(bytes: &[u8]) -> &'static str {
    let (mode, flags, options, name) = match bytes {
        [0x9e] => (64, 0, 0, "sahf"),
        [0x9f] => (64, 0, 0, "lahf"),
        [0xdb, 0xe5] => (32, OLD_FPU, O::OLD_FPU, "frstpm"),
        [0xdf, 0xe1] => (32, OLD_FPU, O::OLD_FPU, "fnstdw"),
        [0xdf, 0xe2] => (32, OLD_FPU, O::OLD_FPU, "fnstsg"),
        [0x0f, 0x04] => (32, LOADALL286, O::LOADALL286, "storeall"),
        [0x0f, 0x0a] => (32, CL1INVMB, O::CL1INVMB, "cl1invmb"),
        _ => panic!("unexpected fixture {bytes:02x?}"),
    };
    reference(mode, bytes, options, DecoderError::None);
    let p = profile(mode, flags).with_options(ALL_FEATURES | STRICT_ENCODING);
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert_eq!(i.mnemonic, name);
    assert!(i.available);
    assert_eq!(i.bytes, bytes);
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out).unwrap();
    assert_eq!(&out[..n], bytes);
    name
}

fn fixed_case(p: Profile, bytes: &[u8], original: &[u8], name: &str) {
    for last in [false, true] {
        let (i, _) = decode_fields(p, bytes, 0, last).unwrap();
        assert_eq!(i.mnemonic, name);
        assert!(!i.available);
        assert_eq!(i.bytes, original);
        assert_eq!(i.advance as usize, original.len());
        let mut out = [0xcc; 15];
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
        assert_eq!(out, [0xcc; 15]);
    }
}

// Drop only redundant segment prefixes. B8, 66 B8 and 48 B8 specify
// immediate fields of 4, 2 and 8 bytes respectively.
fn mov_control(p: Profile, bytes: &[u8]) {
    let opcode = bytes.iter().position(|&b| b == 0xb8).unwrap();
    let width = match bytes[opcode - 1] {
        0x66 => 2,
        0x26 => 4,
        0x48 => 8,
        _ => panic!("unexpected MOV prefix"),
    };
    let end = opcode + 1 + width;
    assert!(end > 15 && bytes.len() < 15);
    assert!(bytes[..end - 15].iter().all(|&b| b == 0x26));
    let mut control = bytes[end - 15..].to_vec();
    control.resize(15, 0x5a);
    let short = &control[..14];
    assert_eq!(
        decode_fields(p, short, 0, false).unwrap_err(),
        Error::NeedMore(1)
    );
    assert_eq!(
        decode_fields(p, short, 0, true).unwrap_err(),
        Error::Truncated
    );
    reference(64, short, 0, DecoderError::NoMoreBytes);
    reference(64, &control, 0, DecoderError::None);
    let (i, f) = decode_fields(p, &control, 0, true).unwrap();
    assert!(i.available);
    assert_eq!(i.mnemonic, "mov");
    assert_eq!(i.bytes, control);
    assert_eq!(f.immediate.unwrap().len as usize, width);
}

fn invalid(p: Profile, bytes: &[u8]) {
    for last in [false, true] {
        assert_eq!(
            decode_fields(p, bytes, 0, last).unwrap_err(),
            Error::Invalid,
            "Varcha {} {bytes:02x?}",
            p.mode
        );
    }
}

fn check(mode: u32, line: &str, mov: bool) {
    let columns: Vec<_> = line.split(',').map(str::trim).collect();
    let [raw, "INVALID", "INVALID", "0", attrs] = columns[..] else {
        panic!("{line}")
    };
    assert!(attrs.contains("err=NoMoreBytes"), "{line}");
    let (options, flags) = match attrs
        .split_whitespace()
        .find_map(|s| s.strip_prefix("decopt="))
    {
        Some("OldFpu") => (O::OLD_FPU, OLD_FPU),
        Some("Loadall286") => (O::LOADALL286, LOADALL286),
        Some("NoLahfSahf64") => (O::NO_LAHF_SAHF_64, NO_LAHF_SAHF64),
        None => (0, 0),
        _ => panic!("{line}"),
    };
    let hex = raw.replace(' ', "");
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
        .collect();
    let p = profile(mode, flags);
    let strict = p.with_options(ALL_FEATURES | STRICT_ENCODING);
    reference(mode, &bytes, options, DecoderError::NoMoreBytes);
    invalid(strict, &bytes);
    let (end, name) = if mov {
        assert_eq!(mode, 64);
        invalid(p, &bytes);
        mov_control(p, &bytes);
        (15, "mov")
    } else {
        let name = fixed_control(&bytes);
        fixed_case(p, &bytes, &bytes, name);
        (bytes.len() + 1, name)
    };

    // Enumerate the first following byte for fixed instructions. For an
    // overlong MOV use the same fill value until *exactly* byte 15.
    let mut guarded = [0; 15];
    guarded[..bytes.len()].copy_from_slice(&bytes);
    for suffix in 0..=255 {
        guarded[bytes.len()..end].fill(suffix);
        let input = &guarded[..end];
        reference(mode, input, options, DecoderError::InvalidInstruction);
        invalid(strict, input);
        if mov {
            invalid(p, input);
        } else {
            fixed_case(p, input, &bytes, name);
        }
    }
}

fn main() {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../iced/src/UnitTests/Intel/Decoder");
    let mut total = 0;
    for (mode, source, lines, mov) in [
        (16, "DecoderTest16.txt", LEGACY, false),
        (32, "DecoderTest32.txt", LEGACY, false),
        (64, "DecoderTest64.txt", LONG, false),
        (64, "DecoderTestMisc64.txt", MOV, true),
    ] {
        let source_text = fs::read_to_string(root.join(source)).unwrap();
        let mut checked = 0;
        for (n, line) in source_text.lines().enumerate() {
            if lines.contains(&(n + 1)) {
                check(mode, line, mov);
                checked += 1;
            }
        }
        assert_eq!(checked, lines.len());
        println!("{source} {checked} rows and {} suffixes", checked * 256);
        total += checked;
    }
    assert_eq!(total, 33);
    println!(
        "{total} known error-priority differences and {} guarded completions verified",
        total * 256
    );
}
