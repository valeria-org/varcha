//! Differential tests against live `/usr/lib/llvm-21/bin/llvm-mc`.
//!
//! Assembles instructions across RV32 and RV64 and every supported extension
//! with `llvm-mc`, decodes them with `varcha-riscv`, checks availability,
//! re-encodes to exact matching bytes, formats both alias and no-alias views,
//! and re-assembles the formatted output with `llvm-mc`.

#![cfg(all(feature = "format", feature = "encode"))]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use varcha_core::{State, Syntax};
use varcha_riscv::*;

const LLVM_MC: &str = "/usr/lib/llvm-21/bin/llvm-mc";
const MATTR: &str = "+m,+a,+f,+d,+q,+c,+zba,+zbb,+zbc,+zbs,+zicond,+zawrs,+zfh,+zfa,+zbkb,+zbkc,+zbkx,+zknd,+zkne,+zknh,+zksed,+zksh,+zicsr,+zifencei,+zcb";

fn assemble_with_llvm(triple: &str, lines: &[&str]) -> Vec<(String, Vec<u8>)> {
    let input = lines.join("\n") + "\n";
    let mut child = Command::new(LLVM_MC)
        .args(["-triple", triple, "-mattr", MATTR, "--show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn llvm-mc");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "llvm-mc ({triple}) failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut results = Vec::new();
    for line in stdout.lines() {
        let Some((_, rest)) = line.split_once("encoding: [") else {
            continue;
        };
        let Some((hex_list, _)) = rest.split_once(']') else {
            continue;
        };
        let bytes: Vec<u8> = hex_list
            .split(',')
            .map(|tok| u8::from_str_radix(tok.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        let text = line.split('#').next().unwrap().trim().to_string();
        results.push((text, bytes));
    }
    assert_eq!(
        results.len(),
        lines.len(),
        "parsed {} of {} lines for {triple}",
        results.len(),
        lines.len()
    );
    results
}

fn check_suite(triple: &str, profile: varcha_core::Profile, samples: &[&str]) {
    let encoded = assemble_with_llvm(triple, samples);
    let mut reasm_alias = Vec::new();
    let mut reasm_raw = Vec::new();
    let mut expected_bytes = Vec::new();

    for (orig, bytes) in &encoded {
        let (inst, _) = decode(profile, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("{triple} failed to decode `{orig}` ({bytes:02x?}): {e:?}"));
        assert!(inst.available, "{triple} `{orig}` unexpectedly unavailable");
        assert_eq!(
            inst.bytes,
            bytes.as_slice(),
            "{triple} `{orig}` length mismatch"
        );

        let mut buf = [0u8; 4];
        let n = encode(&inst, 0, &mut buf)
            .unwrap_or_else(|e| panic!("{triple} failed to encode `{orig}`: {e:?}"));
        assert_eq!(
            &buf[..n],
            bytes.as_slice(),
            "{triple} `{orig}` encode mismatch"
        );

        let mut text = String::new();
        format(&inst, Syntax::Default, &mut text).unwrap();

        let mut raw_inst = inst;
        raw_inst.profile = profile.with_options(opt::NO_ALIASES);
        let mut raw_text = String::new();
        format(&raw_inst, Syntax::Default, &mut raw_text).unwrap();

        reasm_alias.push(text);
        reasm_raw.push(raw_text);
        expected_bytes.push((orig.clone(), bytes.clone()));
    }

    let alias_refs: Vec<&str> = reasm_alias.iter().map(String::as_str).collect();
    let raw_refs: Vec<&str> = reasm_raw.iter().map(String::as_str).collect();
    let back_alias = assemble_with_llvm(triple, &alias_refs);
    let back_raw = assemble_with_llvm(triple, &raw_refs);

    for i in 0..expected_bytes.len() {
        let (orig, want) = &expected_bytes[i];
        // Note: alias formatting may assemble to either compressed or 32-bit equivalent
        // with identical semantics (e.g., `addi a0, a0, 5` -> `c.addi`), so compare
        // `back_raw` byte-for-byte, and verify `back_alias` parses and decodes cleanly.
        assert_eq!(
            &back_raw[i].1, want,
            "{triple} no-alias round-trip mismatch for `{orig}` -> `{}`",
            reasm_raw[i]
        );
        let (alias_dec, _) = decode(profile, &back_alias[i].1, 0, State::default(), true)
            .unwrap_or_else(|e| {
                panic!(
                    "{triple} alias re-asm `{}` failed to decode: {e:?}",
                    reasm_alias[i]
                )
            });
        assert!(
            alias_dec.available,
            "{triple} alias `{}` unavailable",
            reasm_alias[i]
        );
    }
}

#[test]
fn differential_rv64_all_extensions() {
    if !Path::new(LLVM_MC).exists() {
        return;
    }
    let samples = &[
        // RV64I
        "lui a0, 0x12345",
        "auipc a1, 0x10",
        "jal ra, 16",
        "jal zero, -8",
        "jalr ra, a0, 12",
        "jalr zero, ra, 0",
        "beq a0, a1, 8",
        "bne a0, zero, 12",
        "blt a0, a1, -8",
        "bge zero, a0, 8",
        "bltu a0, a1, 16",
        "bgeu a0, a1, 20",
        "lb a0, 4(a1)",
        "lh a0, -2(a1)",
        "lw a0, 0(sp)",
        "ld a0, 16(sp)",
        "lbu a0, 1(a1)",
        "lhu a0, 2(a1)",
        "lwu a0, 4(a1)",
        "sb a0, 1(a1)",
        "sh a0, 2(a1)",
        "sw a0, 4(a1)",
        "sd a0, 8(sp)",
        "addi a0, a1, -17",
        "addi zero, zero, 0",
        "slti a0, a1, 10",
        "sltiu a0, a1, 1",
        "xori a0, a1, -1",
        "ori a0, a1, 0x55",
        "andi a0, a1, 0xff",
        "slli a0, a1, 45",
        "srli a0, a1, 33",
        "srai a0, a1, 63",
        "add a0, a1, a2",
        "sub a0, zero, a1",
        "sll a0, a1, a2",
        "slt a0, a1, a2",
        "sltu a0, zero, a1",
        "xor a0, a1, a2",
        "srl a0, a1, a2",
        "sra a0, a1, a2",
        "or a0, a1, a2",
        "and a0, a1, a2",
        "addiw a0, a1, 7",
        "slliw a0, a1, 5",
        "srliw a0, a1, 5",
        "sraiw a0, a1, 5",
        "addw a0, a1, a2",
        "subw a0, zero, a1",
        "sllw a0, a1, a2",
        "srlw a0, a1, a2",
        "sraw a0, a1, a2",
        "fence iorw, iorw",
        "fence w, 0",
        "fence.tso",
        "fence.i",
        "ecall",
        "ebreak",
        "mret",
        "sret",
        "wfi",
        "sfence.vma",
        "sfence.vma a0",
        "sfence.vma a0, a1",
        // Zicsr
        "csrrw a0, mstatus, a1",
        "csrrs a0, mstatus, zero",
        "csrrc a0, mie, a1",
        "csrrwi a0, fflags, 5",
        "csrrsi a0, frm, 2",
        "csrrci a0, fcsr, 3",
        "rdcycle a0",
        "rdtime a0",
        "rdinstret a0",
        // M
        "mul a0, a1, a2",
        "mulh a0, a1, a2",
        "mulhsu a0, a1, a2",
        "mulhu a0, a1, a2",
        "div a0, a1, a2",
        "divu a0, a1, a2",
        "rem a0, a1, a2",
        "remu a0, a1, a2",
        "mulw a0, a1, a2",
        "divw a0, a1, a2",
        "divuw a0, a1, a2",
        "remw a0, a1, a2",
        "remuw a0, a1, a2",
        // A
        "lr.w a0, (a1)",
        "lr.w.aq a0, (a1)",
        "sc.w.rl a0, a1, (a2)",
        "amoadd.w.aqrl a0, a1, (a2)",
        "amoswap.w a0, a1, (a2)",
        "amoxor.w a0, a1, (a2)",
        "amoand.w a0, a1, (a2)",
        "amoor.w a0, a1, (a2)",
        "amomin.w a0, a1, (a2)",
        "amomax.w a0, a1, (a2)",
        "amominu.w a0, a1, (a2)",
        "amomaxu.w a0, a1, (a2)",
        "lr.d.aqrl a0, (a1)",
        "sc.d a0, a1, (a2)",
        "amoadd.d a0, a1, (a2)",
        "amoswap.d a0, a1, (a2)",
        "amoxor.d a0, a1, (a2)",
        "amoand.d a0, a1, (a2)",
        "amoor.d a0, a1, (a2)",
        "amomin.d a0, a1, (a2)",
        "amomax.d a0, a1, (a2)",
        "amominu.d a0, a1, (a2)",
        "amomaxu.d a0, a1, (a2)",
        // F / D / Q / Zfh / Zfa
        "flw fa0, 4(a1)",
        "fsw fa0, 8(a1)",
        "fld fa0, 16(a1)",
        "fsd fa0, 24(a1)",
        "flq fa0, 32(a1)",
        "fsq fa0, 48(a1)",
        "flh fa0, 2(a1)",
        "fsh fa0, 6(a1)",
        "fmadd.s fa0, fa1, fa2, fa3, rne",
        "fmsub.d fa0, fa1, fa2, fa3, rtz",
        "fnmsub.h fa0, fa1, fa2, fa3, rdn",
        "fnmadd.q fa0, fa1, fa2, fa3, rup",
        "fadd.s fa0, fa1, fa2",
        "fsub.d fa0, fa1, fa2, rmm",
        "fmul.h fa0, fa1, fa2",
        "fdiv.q fa0, fa1, fa2",
        "fsqrt.s fa0, fa1",
        "fsqrt.d fa0, fa1",
        "fsqrt.h fa0, fa1",
        "fsqrt.q fa0, fa1",
        "fsgnj.s fa0, fa1, fa1",
        "fsgnjn.d fa0, fa1, fa1",
        "fsgnjx.h fa0, fa1, fa1",
        "fsgnj.q fa0, fa1, fa2",
        "fmin.s fa0, fa1, fa2",
        "fmax.d fa0, fa1, fa2",
        "fminm.s fa0, fa1, fa2",
        "fmaxm.d fa0, fa1, fa2",
        "fround.s fa0, fa1",
        "froundnx.d fa0, fa1, rne",
        "fcvtmod.w.d a0, fa1, rtz",
        "fmvh.x.q a0, fa1",
        "fmvp.q.x fa0, a1, a2",
        "fleq.s a0, fa1, fa2",
        "fltq.d a0, fa1, fa2",
        "fli.s fa0, 0.4375",
        "fli.d fa0, inf",
        "fli.h fa0, nan",
        "fli.q fa0, -1.0",
        "fcvt.s.d fa0, fa1",
        "fcvt.d.s fa0, fa1",
        "fcvt.h.s fa0, fa1",
        "fcvt.s.h fa0, fa1",
        "fcvt.q.d fa0, fa1",
        "fcvt.d.q fa0, fa1",
        "fcvt.w.s a0, fa1, rtz",
        "fcvt.wu.d a0, fa1, rne",
        "fcvt.l.s a0, fa1",
        "fcvt.lu.q a0, fa1",
        "fcvt.s.w fa0, a1",
        "fcvt.d.wu fa0, a1",
        "fcvt.h.l fa0, a1",
        "fcvt.q.lu fa0, a1",
        "fmv.x.w a0, fa1",
        "fmv.w.x fa0, a1",
        "fmv.x.d a0, fa1",
        "fmv.d.x fa0, a1",
        "fmv.x.h a0, fa1",
        "fmv.h.x fa0, a1",
        "feq.s a0, fa1, fa2",
        "flt.d a0, fa1, fa2",
        "fle.h a0, fa1, fa2",
        "fclass.q a0, fa1",
        // C / Zcb
        "c.nop",
        "c.addi a0, -5",
        "c.addiw a0, 7",
        "c.addi16sp sp, -64",
        "c.addi4spn s0, sp, 16",
        "c.li a0, -1",
        "c.lui a0, 1",
        "c.lui a0, 0xfffff",
        "c.srli s0, 5",
        "c.srai s0, 35",
        "c.andi s0, -1",
        "c.sub s0, s1",
        "c.xor s0, s1",
        "c.or s0, s1",
        "c.and s0, s1",
        "c.subw s0, s1",
        "c.addw s0, s1",
        "c.j 8",
        "c.beqz s0, 8",
        "c.bnez s0, -8",
        "c.slli a0, 33",
        "c.lw s0, 4(s1)",
        "c.ld s0, 8(s1)",
        "c.sw s0, 4(s1)",
        "c.sd s0, 8(s1)",
        "c.fld fs0, 8(s1)",
        "c.fsd fs0, 8(s1)",
        "c.lwsp a0, 4(sp)",
        "c.ldsp a0, 8(sp)",
        "c.swsp a0, 4(sp)",
        "c.sdsp a0, 8(sp)",
        "c.fldsp fa0, 8(sp)",
        "c.fsdsp fa0, 8(sp)",
        "c.jr ra",
        "c.jr a0",
        "c.jalr a0",
        "c.mv a0, a1",
        "c.add a0, a1",
        "c.ebreak",
        "c.lbu s0, 3(s1)",
        "c.lhu s0, 2(s1)",
        "c.lh s0, 0(s1)",
        "c.sb s0, 1(s1)",
        "c.sh s0, 2(s1)",
        "c.zext.b s0",
        "c.sext.b s0",
        "c.zext.h s0",
        "c.sext.h s0",
        "c.zext.w s0",
        "c.not s0",
        "c.mul s0, s1",
        // Zba / Zbb / Zbc / Zbs / Zicond / Zawrs
        "add.uw a0, a1, a2",
        "sh1add a0, a1, a2",
        "sh1add.uw a0, a1, a2",
        "sh2add a0, a1, a2",
        "sh2add.uw a0, a1, a2",
        "sh3add a0, a1, a2",
        "sh3add.uw a0, a1, a2",
        "slli.uw a0, a1, 33",
        "andn a0, a1, a2",
        "orn a0, a1, a2",
        "xnor a0, a1, a2",
        "clz a0, a1",
        "clzw a0, a1",
        "ctz a0, a1",
        "ctzw a0, a1",
        "cpop a0, a1",
        "cpopw a0, a1",
        "max a0, a1, a2",
        "maxu a0, a1, a2",
        "min a0, a1, a2",
        "minu a0, a1, a2",
        "sext.b a0, a1",
        "sext.h a0, a1",
        "zext.h a0, a1",
        "rol a0, a1, a2",
        "rolw a0, a1, a2",
        "ror a0, a1, a2",
        "rori a0, a1, 33",
        "roriw a0, a1, 5",
        "rorw a0, a1, a2",
        "orc.b a0, a1",
        "rev8 a0, a1",
        "clmul a0, a1, a2",
        "clmulh a0, a1, a2",
        "clmulr a0, a1, a2",
        "bclr a0, a1, a2",
        "bclri a0, a1, 33",
        "bext a0, a1, a2",
        "bexti a0, a1, 33",
        "binv a0, a1, a2",
        "binvi a0, a1, 33",
        "bset a0, a1, a2",
        "bseti a0, a1, 33",
        "czero.eqz a0, a1, a2",
        "czero.nez a0, a1, a2",
        "wrs.nto",
        "wrs.sto",
        // Zbkb / Zbkx / Zknd / Zkne / Zknh / Zksed / Zksh
        "pack a0, a1, a2",
        "packh a0, a1, a2",
        "packw a0, a1, a2",
        "brev8 a0, a1",
        "xperm4 a0, a1, a2",
        "xperm8 a0, a1, a2",
        "aes64ds a0, a1, a2",
        "aes64dsm a0, a1, a2",
        "aes64es a0, a1, a2",
        "aes64esm a0, a1, a2",
        "aes64im a0, a1",
        "aes64ks1i a0, a1, 5",
        "aes64ks2 a0, a1, a2",
        "sha256sig0 a0, a1",
        "sha256sig1 a0, a1",
        "sha256sum0 a0, a1",
        "sha256sum1 a0, a1",
        "sha512sig0 a0, a1",
        "sha512sig1 a0, a1",
        "sha512sum0 a0, a1",
        "sha512sum1 a0, a1",
        "sm4ed a0, a1, a2, 2",
        "sm4ks a0, a1, a2, 3",
        "sm3p0 a0, a1",
        "sm3p1 a0, a1",
    ];
    let p = RV64.with_extensions(ext::MASK).with_options(opt::STRICT);
    check_suite("riscv64", p, samples);
}

#[test]
fn differential_rv32_all_extensions() {
    if !Path::new(LLVM_MC).exists() {
        return;
    }
    let samples = &[
        "c.jal 8",
        "c.flw fs0, 4(s1)",
        "c.fsw fs0, 4(s1)",
        "c.flwsp fa0, 4(sp)",
        "c.fswsp fa0, 4(sp)",
        "zext.h a0, a1",
        "rev8 a0, a1",
        "zip a0, a1",
        "unzip a0, a1",
        "fmvh.x.d a0, fa1",
        "fmvp.d.x fa0, a1, a2",
        "aes32dsi a0, a1, a2, 0",
        "aes32dsmi a0, a1, a2, 1",
        "aes32esi a0, a1, a2, 2",
        "aes32esmi a0, a1, a2, 3",
        "sha512sig0h a0, a1, a2",
        "sha512sig0l a0, a1, a2",
        "sha512sig1h a0, a1, a2",
        "sha512sig1l a0, a1, a2",
        "sha512sum0r a0, a1, a2",
        "sha512sum1r a0, a1, a2",
        "c.slli a0, 5",
        "c.srli s0, 5",
        "c.srai s0, 5",
        "rori a0, a1, 5",
        "bseti a0, a1, 5",
        "bclri a0, a1, 5",
        "binvi a0, a1, 5",
        "bexti a0, a1, 5",
        "c.zext.b s0",
        "c.sext.b s0",
        "c.zext.h s0",
        "c.sext.h s0",
        "c.not s0",
        "c.mul s0, s1",
        "sm4ed a0, a1, a2, 1",
        "sm4ks a0, a1, a2, 2",
    ];
    let p = RV32.with_extensions(ext::MASK).with_options(opt::STRICT);
    check_suite("riscv32", p, samples);
}
