//! Form-ID identity lock for `varcha-riscv`.
//!
//! `FORMS.psv` lists every RV32 and RV64 form ID with a representative
//! little-endian byte witness and canonical mnemonic. Rows are append-only:
//! a published `(mode, form)` keeps its meaning forever. Set
//! `VARCHA_LOCK_APPEND=1` to append newly added forms.

#![cfg(feature = "encode")]

use std::collections::BTreeMap;
use varcha_core::{Memory, Operand, Profile, State, Target};
use varcha_riscv::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "profile|form|bytes|mnemonic";

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_lock(text: &'static str) -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, HEADER, "unexpected header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad row: {line}");
        let mode: u32 = cols[0].parse().unwrap();
        let form: u32 = cols[1].parse().unwrap();
        let bytes = decode_hex(cols[2]);
        assert!(
            out.insert((mode, form), (bytes, cols[3])).is_none(),
            "duplicate lock row: {line}"
        );
    }
    out
}

fn mem(base: u16, width: u16, disp: i64) -> Operand<'static> {
    Operand::Mem(Memory {
        base,
        index: 0,
        scale: 0,
        displacement: disp,
        width,
        target: None,
    })
}

fn witness(profile: Profile, form: Form) -> Vec<u8> {
    let a0 = Operand::Reg(REG_A0);
    let a1 = Operand::Reg(REG_A1);
    let a2 = Operand::Reg(REG_A2);
    let s0 = Operand::Reg(REG_S0);
    let s1 = Operand::Reg(REG_S1);
    let sp = Operand::Reg(REG_SP);
    let fa0 = Operand::Reg(REG_FA0);
    let fa1 = Operand::Reg(REG_FA1);
    let fa2 = Operand::Reg(REG_FA2);
    let fa3 = Operand::Reg(REG_FA3);
    let fs0 = Operand::Reg(REG_FS0);

    let mut inst =
        varcha_core::Instruction::new(profile, 0x1000, &[], form as u32, form.mnemonic());
    let ops: &[Operand<'static>] = match form {
        Form::Lui | Form::Auipc | Form::CLui => &[a0, Operand::Imm(1)],
        Form::Jal => &[Operand::Reg(REG_RA), Operand::Target(0x1008)],
        Form::Jalr => &[Operand::Reg(REG_RA), a0, Operand::Signed(0)],
        Form::Beq | Form::Bne | Form::Blt | Form::Bge | Form::Bltu | Form::Bgeu => {
            &[a0, a1, Operand::Target(0x1008)]
        }
        Form::Lb | Form::Lbu => &[a0, mem(REG_A1, 8, 4)],
        Form::Lh | Form::Lhu => &[a0, mem(REG_A1, 16, 4)],
        Form::Lw | Form::Lwu => &[a0, mem(REG_A1, 32, 4)],
        Form::Ld => &[a0, mem(REG_A1, 64, 8)],
        Form::Sb => &[a0, mem(REG_A1, 8, 4)],
        Form::Sh => &[a0, mem(REG_A1, 16, 4)],
        Form::Sw => &[a0, mem(REG_A1, 32, 4)],
        Form::Sd => &[a0, mem(REG_A1, 64, 8)],
        Form::Flh => &[fa0, mem(REG_A1, 16, 2)],
        Form::Flw => &[fa0, mem(REG_A1, 32, 4)],
        Form::Fld => &[fa0, mem(REG_A1, 64, 8)],
        Form::Flq => &[fa0, mem(REG_A1, 128, 16)],
        Form::Fsh => &[fa0, mem(REG_A1, 16, 2)],
        Form::Fsw => &[fa0, mem(REG_A1, 32, 4)],
        Form::Fsd => &[fa0, mem(REG_A1, 64, 8)],
        Form::Fsq => &[fa0, mem(REG_A1, 128, 16)],
        Form::Addi
        | Form::Slti
        | Form::Sltiu
        | Form::Xori
        | Form::Ori
        | Form::Andi
        | Form::Addiw => &[a0, a1, Operand::Signed(5)],
        Form::Slli
        | Form::Srli
        | Form::Srai
        | Form::Slliw
        | Form::Srliw
        | Form::Sraiw
        | Form::SlliUw
        | Form::Rori
        | Form::Roriw
        | Form::Bclri
        | Form::Bexti
        | Form::Binvi
        | Form::Bseti => &[a0, a1, Operand::Imm(3)],
        Form::Fence => &[Operand::Imm(0xf), Operand::Imm(0xf)],
        Form::FenceTso
        | Form::FenceI
        | Form::Ecall
        | Form::Ebreak
        | Form::Uret
        | Form::Sret
        | Form::Mret
        | Form::Dret
        | Form::Wfi
        | Form::WrsNto
        | Form::WrsSto
        | Form::SfenceWInval
        | Form::SfenceInvalIr
        | Form::CNop
        | Form::CEbreak => &[],
        Form::SfenceVma | Form::SinvalVma => &[a0, a1],
        Form::Csrrw | Form::Csrrs | Form::Csrrc => &[a0, Operand::Index(0x300), a1],
        Form::Csrrwi | Form::Csrrsi | Form::Csrrci => &[a0, Operand::Index(0x300), Operand::Imm(5)],
        Form::LrW => &[a0, mem(REG_A1, 32, 0)],
        Form::LrD => &[a0, mem(REG_A1, 64, 0)],
        Form::ScW
        | Form::AmoswapW
        | Form::AmoaddW
        | Form::AmoxorW
        | Form::AmoandW
        | Form::AmoorW
        | Form::AmominW
        | Form::AmomaxW
        | Form::AmominuW
        | Form::AmomaxuW => &[a0, a1, mem(REG_A2, 32, 0)],
        Form::ScD
        | Form::AmoswapD
        | Form::AmoaddD
        | Form::AmoxorD
        | Form::AmoandD
        | Form::AmoorD
        | Form::AmominD
        | Form::AmomaxD
        | Form::AmominuD
        | Form::AmomaxuD => &[a0, a1, mem(REG_A2, 64, 0)],
        Form::FmaddS
        | Form::FmaddD
        | Form::FmaddH
        | Form::FmaddQ
        | Form::FmsubS
        | Form::FmsubD
        | Form::FmsubH
        | Form::FmsubQ
        | Form::FnmsubS
        | Form::FnmsubD
        | Form::FnmsubH
        | Form::FnmsubQ
        | Form::FnmaddS
        | Form::FnmaddD
        | Form::FnmaddH
        | Form::FnmaddQ => &[fa0, fa1, fa2, fa3],
        Form::FaddS
        | Form::FsubS
        | Form::FmulS
        | Form::FdivS
        | Form::FaddD
        | Form::FsubD
        | Form::FmulD
        | Form::FdivD
        | Form::FaddH
        | Form::FsubH
        | Form::FmulH
        | Form::FdivH
        | Form::FaddQ
        | Form::FsubQ
        | Form::FmulQ
        | Form::FdivQ
        | Form::FsgnjS
        | Form::FsgnjnS
        | Form::FsgnjxS
        | Form::FsgnjD
        | Form::FsgnjnD
        | Form::FsgnjxD
        | Form::FsgnjH
        | Form::FsgnjnH
        | Form::FsgnjxH
        | Form::FsgnjQ
        | Form::FsgnjnQ
        | Form::FsgnjxQ
        | Form::FminS
        | Form::FmaxS
        | Form::FminmS
        | Form::FmaxmS
        | Form::FminD
        | Form::FmaxD
        | Form::FminmD
        | Form::FmaxmD
        | Form::FminH
        | Form::FmaxH
        | Form::FminmH
        | Form::FmaxmH
        | Form::FminQ
        | Form::FmaxQ
        | Form::FminmQ
        | Form::FmaxmQ => &[fa0, fa1, fa2],
        Form::FsqrtS
        | Form::FsqrtD
        | Form::FsqrtH
        | Form::FsqrtQ
        | Form::FcvtSD
        | Form::FcvtSH
        | Form::FcvtSQ
        | Form::FcvtDS
        | Form::FcvtDH
        | Form::FcvtDQ
        | Form::FcvtHS
        | Form::FcvtHD
        | Form::FcvtHQ
        | Form::FcvtQS
        | Form::FcvtQD
        | Form::FcvtQH
        | Form::FroundS
        | Form::FroundD
        | Form::FroundH
        | Form::FroundQ
        | Form::FroundnxS
        | Form::FroundnxD
        | Form::FroundnxH
        | Form::FroundnxQ => &[fa0, fa1],
        Form::FeqS
        | Form::FltS
        | Form::FleS
        | Form::FleqS
        | Form::FltqS
        | Form::FeqD
        | Form::FltD
        | Form::FleD
        | Form::FleqD
        | Form::FltqD
        | Form::FeqH
        | Form::FltH
        | Form::FleH
        | Form::FleqH
        | Form::FltqH
        | Form::FeqQ
        | Form::FltQ
        | Form::FleQ
        | Form::FleqQ
        | Form::FltqQ => &[a0, fa0, fa1],
        Form::FcvtWS
        | Form::FcvtWuS
        | Form::FcvtLS
        | Form::FcvtLuS
        | Form::FcvtWD
        | Form::FcvtWuD
        | Form::FcvtLD
        | Form::FcvtLuD
        | Form::FcvtWH
        | Form::FcvtWuH
        | Form::FcvtLH
        | Form::FcvtLuH
        | Form::FcvtWQ
        | Form::FcvtWuQ
        | Form::FcvtLQ
        | Form::FcvtLuQ
        | Form::FmvXW
        | Form::FmvXD
        | Form::FmvXH
        | Form::FmvhXD
        | Form::FmvhXQ
        | Form::FclassS
        | Form::FclassD
        | Form::FclassH
        | Form::FclassQ => &[a0, fa0],
        Form::FcvtmodWD => {
            inst.modifiers = MOD_RM_PRESENT | (1 << MOD_RM_SHIFT);
            &[a0, fa0]
        }
        Form::FcvtSW
        | Form::FcvtSWu
        | Form::FcvtSL
        | Form::FcvtSLu
        | Form::FcvtDW
        | Form::FcvtDWu
        | Form::FcvtDL
        | Form::FcvtDLu
        | Form::FcvtHW
        | Form::FcvtHWu
        | Form::FcvtHL
        | Form::FcvtHLu
        | Form::FcvtQW
        | Form::FcvtQWu
        | Form::FcvtQL
        | Form::FcvtQLu
        | Form::FmvWX
        | Form::FmvDX
        | Form::FmvHX => &[fa0, a0],
        Form::FmvpDX | Form::FmvpQX => &[fa0, a0, a1],
        Form::FliS | Form::FliD | Form::FliH | Form::FliQ => &[fa0, Operand::Index(16)],
        // Compressed
        Form::CAddi4spn => &[s0, sp, Operand::Imm(16)],
        Form::CFld => &[fs0, mem(REG_S1, 64, 8)],
        Form::CLw => &[s0, mem(REG_S1, 32, 4)],
        Form::CFlw => &[fs0, mem(REG_S1, 32, 4)],
        Form::CLd => &[s0, mem(REG_S1, 64, 8)],
        Form::CFsd => &[fs0, mem(REG_S1, 64, 8)],
        Form::CSw => &[s0, mem(REG_S1, 32, 4)],
        Form::CFsw => &[fs0, mem(REG_S1, 32, 4)],
        Form::CSd => &[s0, mem(REG_S1, 64, 8)],
        Form::CAddi | Form::CAddiw => &[a0, a0, Operand::Signed(5)],
        Form::CJal | Form::CJ => &[Operand::Target(0x1008)],
        Form::CLi => &[a0, Operand::Signed(5)],
        Form::CAddi16sp => &[sp, sp, Operand::Signed(-32)],
        Form::CSrli | Form::CSrai => &[s0, s0, Operand::Imm(3)],
        Form::CAndi => &[s0, s0, Operand::Signed(5)],
        Form::CSub
        | Form::CXor
        | Form::COr
        | Form::CAnd
        | Form::CSubw
        | Form::CAddw
        | Form::CMul => &[s0, s0, s1],
        Form::CBeqz | Form::CBnez => &[s0, Operand::Target(0x1008)],
        Form::CSlli => &[a0, a0, Operand::Imm(3)],
        Form::CFldsp => &[fa0, mem(REG_SP, 64, 8)],
        Form::CLwsp => &[a0, mem(REG_SP, 32, 4)],
        Form::CFlwsp => &[fa0, mem(REG_SP, 32, 4)],
        Form::CLdsp => &[a0, mem(REG_SP, 64, 8)],
        Form::CJr | Form::CJalr => &[a0],
        Form::CMv => &[a0, a1],
        Form::CAdd => &[a0, a0, a1],
        Form::CFsdsp => &[fa0, mem(REG_SP, 64, 8)],
        Form::CSwsp => &[a0, mem(REG_SP, 32, 4)],
        Form::CFswsp => &[fa0, mem(REG_SP, 32, 4)],
        Form::CSdsp => &[a0, mem(REG_SP, 64, 8)],
        Form::CLbu => &[s0, mem(REG_S1, 8, 1)],
        Form::CLhu | Form::CLh => &[s0, mem(REG_S1, 16, 2)],
        Form::CSb => &[s0, mem(REG_S1, 8, 1)],
        Form::CSh => &[s0, mem(REG_S1, 16, 2)],
        Form::CZextB | Form::CSextB | Form::CZextH | Form::CSextH | Form::CZextW | Form::CNot => {
            &[s0, s0]
        }
        // Unary bitmanip / crypto
        Form::Clz
        | Form::Clzw
        | Form::Ctz
        | Form::Ctzw
        | Form::Cpop
        | Form::Cpopw
        | Form::SextB
        | Form::SextH
        | Form::ZextH32
        | Form::ZextH64
        | Form::OrcB
        | Form::Brev8
        | Form::Rev8_32
        | Form::Rev8_64
        | Form::Zip
        | Form::Unzip
        | Form::Aes64im
        | Form::Sha256sum0
        | Form::Sha256sum1
        | Form::Sha256sig0
        | Form::Sha256sig1
        | Form::Sha512sum0
        | Form::Sha512sum1
        | Form::Sha512sig0
        | Form::Sha512sig1
        | Form::Sm3p0
        | Form::Sm3p1 => &[a0, a1],
        Form::Aes64ks1i => &[a0, a1, Operand::Imm(5)],
        Form::Aes32esi
        | Form::Aes32esmi
        | Form::Aes32dsi
        | Form::Aes32dsmi
        | Form::Sm4ed
        | Form::Sm4ks => &[a0, a1, a2, Operand::Imm(2)],
        // Standard 3-reg ALU / bitmanip / crypto
        _ => &[a0, a1, a2],
    };
    inst.operands[..ops.len()].copy_from_slice(ops);
    let mut out = [0u8; 4];
    let n = encode(&inst, 0x1000, &mut out)
        .unwrap_or_else(|e| panic!("failed to encode mode {} {:?}: {e:?}", profile.mode, form));
    out[..n].to_vec()
}

fn expected_forms() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut out = BTreeMap::new();
    for mode in [32u32, 64] {
        let p = Profile::new(Target::Riscv, mode).with_extensions(ext::MASK);
        for &form in ALL_FORMS {
            if form.available_on(p) {
                out.insert((mode, form as u32), (witness(p, form), form.mnemonic()));
            }
        }
    }
    out
}

#[test]
fn locked_forms_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    let expected = expected_forms();
    assert!(
        lock.len() >= expected.len(),
        "lock {} < expected {}",
        lock.len(),
        expected.len()
    );
    for (&(mode, form), (bytes, mnemonic)) in &lock {
        let profile = Profile::new(Target::Riscv, mode)
            .with_extensions(ext::MASK)
            .with_options(opt::STRICT);
        let (inst, _) = decode(profile, bytes, 0x1000, State::default(), true)
            .unwrap_or_else(|e| panic!("mode {mode} form {form} failed to decode: {e:?}"));
        assert_eq!(
            (inst.code, inst.mnemonic, inst.bytes),
            (form, *mnemonic, bytes.as_slice()),
            "mode {mode} form {form} changed; form IDs are append-only"
        );
    }
}

#[test]
fn every_form_is_locked() {
    let lock = parse_lock(LOCK);
    let expected = expected_forms();
    let missing: Vec<_> = expected
        .iter()
        .filter(|(k, _)| !lock.contains_key(*k))
        .collect();
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
        let mut text = std::fs::read_to_string(path).unwrap();
        for ((mode, form), (bytes, mnemonic)) in missing {
            text.push_str(&format!("{mode}|{form}|{}|{mnemonic}\n", encode_hex(bytes)));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let ((mode, form), _) = missing[0];
    panic!(
        "{} forms are not locked, the first is mode {mode} {form}; set VARCHA_LOCK_APPEND=1",
        missing.len()
    );
}
