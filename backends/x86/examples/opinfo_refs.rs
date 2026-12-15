//! List the canonical encoding and `op_info` record of every form ID, for
//! the reference comparison in `tools/check_opinfo_refs.py`.
//!
//! ```sh
//! cargo run --release -p varcha-x86 --all-features --example opinfo_refs > target/a5ref/varcha.tsv
//! ```
//!
//! One row per mode (default profile of 16-, 32- and 64-bit code), form ID
//! and operand shape that `representative` can build. The row holds the
//! bytes `encode` emits at IP 0, the Intel listing, every public `OpInfo`
//! field of `op_info_for` on that representative, the CPUID requirements,
//! the explicit operands the representative reads and writes, and the
//! flags it reads and changes. The `class` column is Varcha's own view:
//! `apx` for REX2, map 4 or an APX_F requirement, `avx10.N` for an AVX10
//! version N requirement, `other` otherwise. No reference is read here.
//!
//! With `--decode`, read `<mode> <hex>` lines from standard input instead
//! and print the default profile's decoding of each: consumed length,
//! form ID, availability and Intel listing, or the error. The checker uses
//! it for the bytes a reference encoder chose.
#[cfg(not(all(feature = "encode", feature = "format")))]
fn main() {
    eprintln!("enable encode and format");
}

#[cfg(all(feature = "encode", feature = "format"))]
fn main() {
    dump::main();
}

#[cfg(all(feature = "encode", feature = "format"))]
mod dump {
    use std::fmt::Write as _;
    use std::io::BufRead as _;
    use varcha_core::{State, Syntax};
    use varcha_x86::*;

    fn cpuid_text(info: &OpInfo) -> String {
        let Some(r) = info.cpuid() else {
            return "-".into();
        };
        let mut out = String::new();
        for (k, tests) in r.alternatives().enumerate() {
            if k > 0 {
                out.push('|');
            }
            for (j, t) in tests.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                let reg = match t.register {
                    cpuid::CpuidRegister::Eax => "eax",
                    cpuid::CpuidRegister::Ebx => "ebx",
                    cpuid::CpuidRegister::Ecx => "ecx",
                    cpuid::CpuidRegister::Edx => "edx",
                };
                let _ = write!(
                    out,
                    "{:x}.{:x}.{reg}.{:x}.{:x}{}",
                    t.leaf,
                    t.subleaf,
                    t.mask,
                    t.value,
                    if t.at_least { ".ge" } else { "" }
                );
            }
        }
        out
    }

    fn class(info: &OpInfo) -> String {
        let mut apx = info.encoding == Encoding::Rex2 || info.map == OpcodeMap::Map4;
        let mut version = 0;
        if let Some(r) = info.cpuid() {
            for t in r.alternatives().flatten() {
                if (t.leaf, t.subleaf, t.register, t.mask)
                    == (7, 1, cpuid::CpuidRegister::Edx, 1 << 21)
                {
                    apx = true;
                }
                if (t.leaf, t.mask, t.at_least) == (0x24, 255, true) {
                    version = version.max(t.value);
                }
            }
        }
        match (apx, version) {
            (true, _) => "apx".into(),
            (false, 0 | 1) => "other".into(),
            (false, v) => format!("avx10.{v}"),
        }
    }

    const FLAG_NAMES: [(OpFlags, &str); 16] = [
        (OpFlags::LOCK, "lock"),
        (OpFlags::XACQUIRE, "xacquire"),
        (OpFlags::XRELEASE, "xrelease"),
        (OpFlags::REP, "rep"),
        (OpFlags::REPNE, "repne"),
        (OpFlags::BND, "bnd"),
        (OpFlags::BROADCAST, "broadcast"),
        (OpFlags::ROUNDING, "rounding"),
        (OpFlags::SAE, "sae"),
        (OpFlags::MASK, "mask"),
        (OpFlags::MASK_REQUIRED, "mask-required"),
        (OpFlags::ZEROING, "zeroing"),
        (OpFlags::PRIVILEGED, "cpl0"),
        (OpFlags::NDD, "ndd"),
        (OpFlags::NF, "nf"),
        (OpFlags::ZU, "zu"),
    ];

    fn opt<T: std::fmt::Debug>(v: Option<T>) -> String {
        v.map_or_else(|| "-".into(), |v| format!("{v:?}"))
    }

    fn decode_lines() {
        let mut out = String::new();
        for line in std::io::stdin().lock().lines() {
            let line = line.expect("read standard input");
            let (mode, hex) = line.split_once(' ').expect("<mode> <hex>");
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).expect("hex byte"))
                .collect();
            let mut p = DEFAULT;
            p.mode = mode.parse().expect("mode");
            match decode(p, &bytes, 0, State::default(), true) {
                Ok((i, _)) => {
                    let mut text = String::new();
                    format(&i, Syntax::Intel, &mut text).expect("format");
                    let _ = writeln!(
                        out,
                        "{mode}\t{hex}\tok\t{}\t{:#x}\t{}\t{text}",
                        i.bytes.len(),
                        i.code,
                        i.available
                    );
                }
                Err(e) => {
                    let _ = writeln!(out, "{mode}\t{hex}\t{e:?}");
                }
            }
        }
        print!("{out}");
    }

    pub fn main() {
        if std::env::args().nth(1).as_deref() == Some("--decode") {
            return decode_lines();
        }
        let mut out = String::new();
        out.push_str(
            "mode\tcode\tshape\tclass\tbytes\ttext\tmnemonic\tencoding\tmap\tprefix\topcode\tgroup\t\
             rm_group\tmodrm\toperand_size\taddress_size\tw\tl\toperands\tmemory_bits\t\
             broadcast_bits\tmodes\tflags\tcpuid\top_code_string\tinstruction_string\treads\t\
             writes\tflags_read\tflags_changed\n",
        );
        for mode in [16u32, 32, 64] {
            let mut p = DEFAULT;
            p.mode = mode;
            for code in forms(p) {
                for (shape, label) in [
                    (OperandShape::Register, "reg"),
                    (OperandShape::Memory, "mem"),
                ] {
                    let Ok(i) = representative(p, code, shape) else {
                        continue;
                    };
                    let info = op_info_for(&i).expect("op_info_for a representative");
                    let mut buf = [0u8; 15];
                    let n = encode(&i, 0, &mut buf).expect("encode a representative");
                    let mut text = String::new();
                    format(&i, Syntax::Intel, &mut text).expect("format");
                    let operands: Vec<String> =
                        info.operands().iter().map(|k| format!("{k:?}")).collect();
                    let flags: Vec<&str> = FLAG_NAMES
                        .iter()
                        .filter(|(bit, _)| info.flags.contains(*bit))
                        .map(|(_, name)| *name)
                        .collect();
                    let e = analyze(&i, None);
                    let changed = e.written | e.set | e.cleared | e.undefined;
                    let bytes: String = buf[..n].iter().map(|b| format!("{b:02x}")).collect();
                    let _ = writeln!(
                        out,
                        "{mode}\t{code:#x}\t{label}\t{}\t{bytes}\t{text}\t{}\t{:?}\t{:?}\t{:?}\t{:#04x}\t\
                         {}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:#x}\t{:#x}\t\
                         {:#x}\t{:#x}",
                        class(&info),
                        info.mnemonic,
                        info.encoding,
                        info.map,
                        info.prefix,
                        info.opcode,
                        opt(info.group),
                        opt(info.rm_group),
                        opt(info.modrm),
                        opt(info.operand_size),
                        opt(info.address_size),
                        opt(info.w),
                        opt(info.l),
                        if operands.is_empty() {
                            "-".into()
                        } else {
                            operands.join(";")
                        },
                        info.memory_bits,
                        info.broadcast_bits,
                        info.modes,
                        if flags.is_empty() {
                            "-".into()
                        } else {
                            flags.join(",")
                        },
                        cpuid_text(&info),
                        info.op_code_string(),
                        info.instruction_string(),
                        e.reads,
                        e.writes,
                        e.read,
                        changed,
                    );
                }
            }
        }
        print!("{out}");
    }
}
