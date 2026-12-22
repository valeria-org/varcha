//! Tests for `select` and `exact` across standard MIPS32/64 (pre-R6 and R6),
//! microMIPS, and MIPS16e/MIPS16e2, plus live round-trips against LLVM 21 `llvm-mc`.
#![cfg(feature = "asm")]

use Operand::{Imm, Index, Mem, Reg, Signed, Target as To};
use std::io::Write;
use std::process::{Command, Stdio};
use varcha_core::{Error, Memory, Operand, Profile, State, Syntax};
use varcha_mips::*;

fn mem(base: u16, displacement: i64) -> Operand<'static> {
    Mem(Memory {
        base,
        displacement,
        ..Default::default()
    })
}

fn roundtrip(
    p: Profile,
    ip: u64,
    mnem: &str,
    ops: &[Operand<'_>],
) -> varcha_core::Instruction<'static> {
    let i =
        select(p, ip, mnem, ops).unwrap_or_else(|e| panic!("{p:?} {mnem} {ops:?} failed: {e:?}"));
    let mut buf = [0u8; 4];
    let n = encode(&i, ip, &mut buf).unwrap();
    let (dec, _) = decode(p, &buf[..n], ip, State::default(), true).unwrap();
    assert_eq!(dec.code, i.code);
    assert_eq!(dec.mnemonic, i.mnemonic);
    assert_eq!(dec.operands, i.operands);
    assert_eq!(dec.modifiers, i.modifiers);
    assert_eq!(dec.flow, i.flow);
    assert_eq!(dec.effects, i.effects);
    let ex = exact(&dec).unwrap();
    assert!(ex.bytes.is_empty());
    assert_eq!(ex.code, dec.code);
    assert_eq!(ex.mnemonic, dec.mnemonic);
    assert_eq!(ex.operands, dec.operands);
    assert_eq!(ex.modifiers, dec.modifiers);
    i
}

#[test]
fn select_standard_mips32_r2() {
    let p = MIPS32.with_options(FP64 | PAIRED_SINGLE | EVA | COP2 | LLB | XPA | TLBINV);
    let ip = 0x1000;
    // Case-insensitivity & aliases.
    assert_eq!(
        roundtrip(p, ip, "NOP", &[]).operands(),
        &[Reg(0), Reg(0), Imm(0)]
    );
    assert_eq!(
        roundtrip(p, ip, "ssnop", &[]).operands(),
        &[Reg(0), Reg(0), Imm(1)]
    );
    assert_eq!(
        roundtrip(p, ip, "EHB", &[]).operands(),
        &[Reg(0), Reg(0), Imm(3)]
    );
    assert_eq!(
        roundtrip(p, ip, "pause", &[]).operands(),
        &[Reg(0), Reg(0), Imm(5)]
    );
    assert_eq!(roundtrip(p, ip, "move", &[Reg(4), Reg(5)]).mnemonic, "addu");
    assert_eq!(
        roundtrip(p, ip, "li", &[Reg(2), Signed(4001)]).mnemonic,
        "addiu"
    );
    assert_eq!(
        roundtrip(p, ip, "li", &[Reg(2), Imm(40000)]).mnemonic,
        "ori"
    );
    assert_eq!(roundtrip(p, ip, "b", &[To(0x1020)]).mnemonic, "beq");
    assert_eq!(roundtrip(p, ip, "bal", &[To(0x1020)]).mnemonic, "bgezal");

    // Integer, shifts, mul/div, bitfields, mem, atomics, traps, COP0, HWR, FPU, PS.
    roundtrip(p, ip, "addu", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(p, ip, "rotr", &[Reg(8), Reg(9), Imm(4)]);
    roundtrip(p, ip, "mul", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(p, ip, "div", &[Reg(9), Reg(10)]);
    roundtrip(p, ip, "movz", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(p, ip, "seb", &[Reg(8), Reg(9)]);
    roundtrip(p, ip, "wsbh", &[Reg(8), Reg(9)]);
    roundtrip(p, ip, "clz", &[Reg(8), Reg(9)]);
    roundtrip(p, ip, "ext", &[Reg(8), Reg(9), Imm(4), Imm(8)]);
    roundtrip(p, ip, "ins", &[Reg(8), Reg(9), Imm(4), Imm(8)]);
    roundtrip(p, ip, "lw", &[Reg(2), mem(29, 16)]);
    roundtrip(p, ip, "sw", &[Reg(2), mem(29, 16)]);
    roundtrip(p, ip, "ll", &[Reg(2), mem(4, 0)]);
    roundtrip(p, ip, "sc", &[Reg(2), mem(4, 0)]);
    roundtrip(p, ip, "lle", &[Reg(2), mem(4, 8)]);
    roundtrip(p, ip, "bne", &[Reg(2), Reg(3), To(0x1010)]);
    roundtrip(p, ip, "jal", &[To(0x1040)]);
    roundtrip(p, ip, "jalr", &[Reg(9)]);
    roundtrip(p, ip, "jr", &[Reg(31)]);
    roundtrip(p, ip, "syscall", &[]);
    roundtrip(p, ip, "teq", &[Reg(2), Reg(3)]);
    roundtrip(p, ip, "mfc0", &[Reg(2), Reg(12)]);
    roundtrip(p, ip, "rdhwr", &[Reg(2), Reg(29)]);
    roundtrip(p, ip, "eretnc", &[]);
    roundtrip(p, ip, "tlbinv", &[]);
    roundtrip(p, ip, "add.s", &[Reg(0), Reg(2), Reg(4)]);
    roundtrip(p, ip, "add.d", &[Reg(0), Reg(2), Reg(4)]);
    roundtrip(p, ip, "add.ps", &[Reg(0), Reg(2), Reg(4)]);
    roundtrip(p, ip, "c.eq.s", &[Reg(2), Reg(4)]);
    roundtrip(p, ip, "bc1t", &[To(0x1020)]);
    roundtrip(p, ip, "lwc1", &[Reg(0), mem(29, 8)]);
    roundtrip(p, ip, "mfc1", &[Reg(2), Reg(0)]);
}

#[test]
fn select_standard_mips64_r2_and_r6() {
    let m64 = MIPS64;
    let ip = 0x1000;
    assert_eq!(roundtrip(m64, ip, "move", &[Reg(4), Reg(5)]).mnemonic, "or");
    roundtrip(m64, ip, "daddiu", &[Reg(2), Reg(0), Signed(5058)]);
    roundtrip(m64, ip, "daddu", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(m64, ip, "dsll32", &[Reg(8), Reg(9), Imm(4)]);
    roundtrip(m64, ip, "dsbh", &[Reg(8), Reg(9)]);
    roundtrip(m64, ip, "dshd", &[Reg(8), Reg(9)]);
    roundtrip(m64, ip, "dclz", &[Reg(8), Reg(9)]);
    roundtrip(m64, ip, "dext", &[Reg(8), Reg(9), Imm(4), Imm(8)]);
    roundtrip(m64, ip, "dins", &[Reg(8), Reg(9), Imm(36), Imm(8)]);
    roundtrip(m64, ip, "ld", &[Reg(2), mem(29, 16)]);
    roundtrip(m64, ip, "sd", &[Reg(2), mem(29, 16)]);
    roundtrip(m64, ip, "lld", &[Reg(2), mem(4, 0)]);
    roundtrip(m64, ip, "scd", &[Reg(2), mem(4, 0)]);

    let r6_32 = MIPS32.with_options(R6);
    roundtrip(r6_32, ip, "mul", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_32, ip, "muh", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_32, ip, "div", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_32, ip, "mod", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_32, ip, "bc", &[To(0x1040)]);
    roundtrip(r6_32, ip, "balc", &[To(0x1040)]);
    roundtrip(r6_32, ip, "beqc", &[Reg(4), Reg(5), To(0x1020)]);
    roundtrip(r6_32, ip, "bovc", &[Reg(5), Reg(4), To(0x1020)]);
    roundtrip(r6_32, ip, "jic", &[Reg(4), Signed(0)]);
    roundtrip(r6_32, ip, "jr", &[Reg(31)]);
    roundtrip(r6_32, ip, "addiupc", &[Reg(4), To(0x1040)]);
    roundtrip(r6_32, ip, "auipc", &[Reg(4), To(0x11000)]);
    roundtrip(r6_32, ip, "aluipc", &[Reg(4), To(0x10000)]);
    roundtrip(r6_32, ip, "cmp.eq.s", &[Reg(0), Reg(2), Reg(4)]);
    roundtrip(r6_32, ip, "bc1eqz", &[Reg(0), To(0x1020)]);
    roundtrip(r6_32, ip, "llwp", &[Reg(2), Reg(3), mem(4, 0)]);
    roundtrip(r6_32, ip, "scwp", &[Reg(2), Reg(3), mem(4, 0)]);
    roundtrip(r6_32, ip, "sigrie", &[Imm(7)]);

    let r6_64 = MIPS64.with_options(R6);
    roundtrip(r6_64, ip, "daui", &[Reg(8), Reg(9), Imm(0x1234)]);
    roundtrip(r6_64, ip, "dahi", &[Reg(8), Imm(0x1234)]);
    roundtrip(r6_64, ip, "dati", &[Reg(8), Imm(0x1234)]);
    roundtrip(r6_64, ip, "dmul", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_64, ip, "dmodu", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(r6_64, ip, "dlsa", &[Reg(8), Reg(9), Reg(10), Imm(2)]);
    roundtrip(r6_64, ip, "dalign", &[Reg(8), Reg(9), Reg(10), Imm(3)]);
    roundtrip(r6_64, ip, "dbitswap", &[Reg(8), Reg(9)]);
    roundtrip(r6_64, ip, "ldpc", &[Reg(8), To(0x1020)]);
    roundtrip(r6_64, ip, "lwupc", &[Reg(8), To(0x1020)]);
    roundtrip(r6_64, ip, "lldp", &[Reg(2), Reg(3), mem(4, 0)]);
    roundtrip(r6_64, ip, "scdp", &[Reg(2), Reg(3), mem(4, 0)]);
}

#[test]
fn select_micro_and_mips16() {
    let um = MIPS32.with_options(MICROMIPS);
    let ip = 0x1002;
    assert_eq!(roundtrip(um, ip, "li16", &[Reg(2), Signed(7)]).advance, 2);
    assert_eq!(roundtrip(um, ip, "li", &[Reg(2), Signed(7)]).advance, 2);
    assert_eq!(roundtrip(um, ip, "li", &[Reg(8), Signed(4001)]).advance, 4);
    assert_eq!(
        roundtrip(um, ip, "addu16", &[Reg(2), Reg(3), Reg(4)]).advance,
        2
    );
    assert_eq!(roundtrip(um, ip, "move16", &[Reg(8), Reg(9)]).advance, 2);
    assert_eq!(roundtrip(um, ip, "b16", &[To(0x1020)]).advance, 2);
    assert_eq!(roundtrip(um, ip, "b", &[To(0x1020)]).advance, 2);
    assert_eq!(roundtrip(um, ip, "b", &[To(0x2000)]).advance, 4);
    roundtrip(um, ip, "addu", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(um, ip, "lw", &[Reg(2), mem(29, 8)]);
    roundtrip(um, ip, "add.s", &[Reg(0), Reg(2), Reg(4)]);
    roundtrip(um, ip, "syscall", &[]);

    let um6 = MIPS32.with_options(MICROMIPS | R6);
    roundtrip(um6, ip, "bc16", &[To(0x1020)]);
    roundtrip(um6, ip, "bc", &[To(0x2000)]);
    roundtrip(um6, ip, "mul", &[Reg(8), Reg(9), Reg(10)]);
    roundtrip(um6, ip, "jic", &[Reg(4), Signed(0)]);

    let m16 = MIPS32.with_options(MIPS16);
    assert_eq!(roundtrip(m16, ip, "nop", &[]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "li", &[Reg(2), Imm(10)]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "li", &[Reg(2), Imm(1000)]).advance, 4);
    assert_eq!(
        roundtrip(m16, ip, "addiu", &[Reg(2), Reg(3), Signed(4)]).advance,
        2
    );
    assert_eq!(
        roundtrip(m16, ip, "addiu", &[Reg(2), Reg(3), Signed(100)]).advance,
        4
    );
    assert_eq!(roundtrip(m16, ip, "b", &[To(0x1020)]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "jal", &[To(0x1040)]).advance, 4);
    assert_eq!(roundtrip(m16, ip, "jr", &[Reg(31)]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "jrc", &[Reg(31)]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "lw", &[Reg(2), mem(3, 8)]).advance, 2);
    assert_eq!(roundtrip(m16, ip, "sw", &[Reg(31), mem(29, 4)]).advance, 2);

    let e2 = MIPS32E2_MT;
    roundtrip(e2, ip, "lui", &[Reg(2), Imm(0x1234)]);
    roundtrip(e2, ip, "ehb", &[]);
    roundtrip(e2, ip, "pause", &[]);
    roundtrip(e2, ip, "sync", &[Imm(16)]);
    roundtrip(e2, ip, "mfc0", &[Reg(2), Index(12), Imm(0)]);
    roundtrip(e2, ip, "di", &[]);
    roundtrip(e2, ip, "di", &[Reg(2)]);
    roundtrip(e2, ip, "dmt", &[]);
    roundtrip(e2, ip, "emt", &[Reg(2)]);
    roundtrip(e2, ip, "ext", &[Reg(2), Reg(3), Imm(4), Imm(8)]);
    roundtrip(e2, ip, "ins", &[Reg(2), Reg(0), Imm(4), Imm(8)]);
}

#[test]
fn exact_rejections() {
    let p = MIPS32;
    let mut i = select(p, 0x1000, "addu", &[Reg(8), Reg(9), Reg(10)]).unwrap();
    assert!(exact(&i).is_ok());

    i.opcode_offset = 1;
    assert_eq!(exact(&i), Err(Error::Operand));
    i.opcode_offset = 0;

    i.available = false;
    assert_eq!(exact(&i), Err(Error::Profile));
    i.available = true;

    i.mnemonic = "subu";
    assert_eq!(exact(&i), Err(Error::Operand));
    i.mnemonic = "addu";

    i.modifiers |= ANNUL_ON_FALSE;
    assert_eq!(exact(&i), Err(Error::Context));
}

fn llvm_mc_bytes(triple: &str, mcpu: &str, line: &str) -> Vec<u8> {
    let mut child = Command::new("/usr/lib/llvm-21/bin/llvm-mc")
        .args([
            &format!("-triple={triple}"),
            &format!("-mcpu={mcpu}"),
            "-show-encoding",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("llvm-mc");
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, ".set noat\n.set noreorder\n{line}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "llvm-mc failed for {line}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let enc = stdout
        .lines()
        .find_map(|l| l.split_once("encoding: [").map(|x| x.1))
        .unwrap_or_else(|| panic!("no encoding for {line}: {stdout}"));
    let list = enc.split(']').next().unwrap();
    list.split(',')
        .map(|s| {
            let t = s.trim().strip_prefix("0x").unwrap();
            u8::from_str_radix(t, 16).unwrap()
        })
        .collect()
}

#[test]
fn select_matches_llvm_21() {
    let cases: &[(&str, &str, Profile, &str, &[Operand<'_>])] = &[
        (
            "mipsel",
            "mips32r2",
            MIPS32,
            "addu",
            &[Reg(8), Reg(9), Reg(10)],
        ),
        (
            "mipsel",
            "mips32r2",
            MIPS32,
            "addiu",
            &[Reg(2), Reg(0), Signed(4001)],
        ),
        ("mipsel", "mips32r2", MIPS32, "syscall", &[]),
        ("mipsel", "mips32r2", MIPS32, "seb", &[Reg(8), Reg(9)]),
        ("mipsel", "mips32r2", MIPS32, "wsbh", &[Reg(8), Reg(9)]),
        (
            "mips",
            "mips32r2",
            MIPS32.with_options(BIG_ENDIAN),
            "lw",
            &[Reg(2), mem(29, 16)],
        ),
        (
            "mips64el",
            "mips64r2",
            MIPS64,
            "daddiu",
            &[Reg(2), Reg(0), Signed(5058)],
        ),
        ("mips64el", "mips64r2", MIPS64, "dsbh", &[Reg(8), Reg(9)]),
        (
            "mips64",
            "mips64r2",
            MIPS64.with_options(BIG_ENDIAN),
            "sd",
            &[Reg(2), mem(29, 16)],
        ),
        (
            "mipsel",
            "mips32r6",
            MIPS32.with_options(R6),
            "mul",
            &[Reg(8), Reg(9), Reg(10)],
        ),
        (
            "mipsel",
            "mips32r6",
            MIPS32.with_options(R6),
            "mod",
            &[Reg(8), Reg(9), Reg(10)],
        ),
        (
            "mips64el",
            "mips64r6",
            MIPS64.with_options(R6),
            "dmodu",
            &[Reg(8), Reg(9), Reg(10)],
        ),
    ];
    for &(triple, mcpu, p, mnem, ops) in cases {
        let inst = select(p, 0x1000, mnem, ops).unwrap();
        let mut buf = [0u8; 4];
        let n = encode(&inst, 0x1000, &mut buf).unwrap();
        let mut asm = String::new();
        format(&inst, Syntax::Default, &mut asm).unwrap();
        let expected = llvm_mc_bytes(triple, mcpu, &asm);
        assert_eq!(&buf[..n], expected.as_slice(), "{triple} {mcpu} `{asm}`");
    }
}
