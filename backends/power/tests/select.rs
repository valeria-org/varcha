//! Tests for `select` and `exact` across Power sub-ISAs, plus live `llvm-mc` checks.
#![cfg(feature = "asm")]

use std::io::Write;
use std::process::{Command, Stdio};
use varcha_core::{
    Error, Memory,
    Operand::{self, Imm, Mem, Reg, Signed, Target as To},
    Profile, State,
};
use varcha_power::{fp::fpr, mma, vector::*, *};

fn check_select(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> varcha_core::Instruction<'static> {
    let i = select(p, ip, name, ops)
        .unwrap_or_else(|e| panic!("select({p:?}, 0x{ip:x}, {name:?}, {ops:?}) failed: {e:?}"));
    assert!(i.bytes.is_empty());
    let mut buf = [0u8; 8];
    let n = encode(&i, ip, &mut buf).unwrap();
    let (dec, _) = decode(p, &buf[..n], ip, State::default(), true).unwrap();
    assert_eq!(dec.code, i.code, "{name}");
    assert_eq!(dec.mnemonic, i.mnemonic, "{name}");
    assert_eq!(dec.operands, i.operands, "{name}");
    assert_eq!(dec.modifiers, i.modifiers, "{name}");
    assert_eq!(exact(&dec).unwrap(), i, "{name}");
    i
}

#[test]
fn exact_validation() {
    let p = PPC64;
    let raw = 0x3864_0005u32.to_be_bytes(); // addi r3, r4, 5
    let mut i = decode(p, &raw, 0x1000, State::default(), true).unwrap().0;
    let ex = exact(&i).unwrap();
    assert!(ex.bytes.is_empty());
    assert_eq!(ex.code, i.code);
    assert_eq!(ex.operands, i.operands);

    i.opcode_offset = 1;
    assert_eq!(exact(&i), Err(Error::Operand));
    i.opcode_offset = 0;

    i.available = false;
    assert_eq!(exact(&i), Err(Error::Profile));
}

#[test]
fn select_classic_aliases_and_sub_isas() {
    let p32 = PPC32;
    let p64 = PPC64;
    let p64_le = PPC64.with_options(LITTLE_ENDIAN);
    let p10 = PPC64.with_options(POWER10);
    let p10_le = PPC64.with_options(POWER10 | LITTLE_ENDIAN);
    let mem = |base, disp, width| {
        Mem(Memory {
            base,
            displacement: disp,
            width,
            ..Memory::default()
        })
    };
    let idx = |base, index, width| {
        Mem(Memory {
            base,
            index,
            scale: 1,
            width,
            ..Memory::default()
        })
    };
    let pcrel = |target, width| {
        Mem(Memory {
            base: PC,
            target: Some(target),
            width,
            ..Memory::default()
        })
    };

    // Standard aliases on PPC32 BE & PPC64 BE/LE.
    for p in [p32, p64, p64_le] {
        assert_eq!(check_select(p, 0x1000, "nop", &[]).mnemonic, "ori");
        assert_eq!(check_select(p, 0x1000, "xnop", &[]).mnemonic, "xori");
        assert_eq!(
            check_select(p, 0x1000, "li", &[Reg(3), Signed(42)]).mnemonic,
            "addi"
        );
        assert_eq!(
            check_select(p, 0x1000, "LIS", &[Reg(3), Signed(1)]).mnemonic,
            "addis"
        );
        assert_eq!(
            check_select(p, 0x1000, "la", &[Reg(3), mem(1, 16, 0)]).mnemonic,
            "addi"
        );
        assert_eq!(
            check_select(p, 0x1000, "mr", &[Reg(3), Reg(4)]).mnemonic,
            "or"
        );
        assert_eq!(
            check_select(p, 0x1000, "mr.", &[Reg(3), Reg(4)]).mnemonic,
            "or."
        );
        assert_eq!(
            check_select(p, 0x1000, "not", &[Reg(3), Reg(4)]).mnemonic,
            "nor"
        );
        assert_eq!(
            check_select(p, 0x1000, "not.", &[Reg(3), Reg(4)]).mnemonic,
            "nor."
        );
        assert_eq!(
            check_select(p, 0x1000, "neg", &[Reg(3), Reg(4)]).mnemonic,
            "neg"
        );
        assert_eq!(check_select(p, 0x1000, "blr", &[]).mnemonic, "bclr");
        assert_eq!(check_select(p, 0x1000, "blrl", &[]).mnemonic, "bclrl");
        assert_eq!(check_select(p, 0x1000, "bctr", &[]).mnemonic, "bcctr");
        assert_eq!(check_select(p, 0x1000, "bctrl", &[]).mnemonic, "bcctrl");
        for br in ["beq", "bne", "blt", "ble", "bgt", "bge", "bso", "bns"] {
            assert_eq!(check_select(p, 0x1000, br, &[To(0x1010)]).mnemonic, "bc");
            assert_eq!(
                check_select(p, 0x1000, br, &[Imm(3), To(0x1010)]).mnemonic,
                "bc"
            );
        }
        assert_eq!(
            check_select(p, 0x1000, "bdnz", &[To(0x1008)]).mnemonic,
            "bc"
        );
        assert_eq!(check_select(p, 0x1000, "bdz", &[To(0x1008)]).mnemonic, "bc");
        assert_eq!(
            check_select(p, 0x1000, "cmpwi", &[Reg(3), Signed(0)]).mnemonic,
            "cmpwi"
        );
        assert_eq!(
            check_select(p, 0x1000, "cmplwi", &[Reg(3), Imm(5)]).mnemonic,
            "cmplwi"
        );
        assert_eq!(
            check_select(p, 0x1000, "cmpw", &[Reg(3), Reg(4)]).mnemonic,
            "cmp"
        );
        assert_eq!(
            check_select(p, 0x1000, "cmplw", &[Reg(3), Reg(4)]).mnemonic,
            "cmpl"
        );
        assert_eq!(check_select(p, 0x1000, "trap", &[]).mnemonic, "tw");
        assert_eq!(
            check_select(p, 0x1000, "twi", &[Imm(31), Reg(3), Signed(0)]).mnemonic,
            "twi"
        );
        assert_eq!(
            check_select(p, 0x1000, "rotlwi", &[Reg(3), Reg(4), Imm(5)]).mnemonic,
            "rlwinm"
        );
        assert_eq!(
            check_select(p, 0x1000, "rotrwi", &[Reg(3), Reg(4), Imm(5)]).mnemonic,
            "rlwinm"
        );
        assert_eq!(
            check_select(p, 0x1000, "slwi", &[Reg(3), Reg(4), Imm(4)]).mnemonic,
            "rlwinm"
        );
        assert_eq!(
            check_select(p, 0x1000, "srwi", &[Reg(3), Reg(4), Imm(4)]).mnemonic,
            "rlwinm"
        );
        assert_eq!(
            check_select(p, 0x1000, "clrlwi", &[Reg(3), Reg(4), Imm(8)]).mnemonic,
            "rlwinm"
        );
        assert_eq!(check_select(p, 0x1000, "sync", &[]).mnemonic, "sync");
        assert_eq!(check_select(p, 0x1000, "lwsync", &[]).mnemonic, "sync");
        assert_eq!(check_select(p, 0x1000, "ptesync", &[]).mnemonic, "sync");
        assert_eq!(check_select(p, 0x1000, "eieio", &[]).mnemonic, "eieio");
        assert_eq!(check_select(p, 0x1000, "isync", &[]).mnemonic, "isync");
        assert_eq!(check_select(p, 0x1000, "sc", &[]).mnemonic, "sc");
        assert_eq!(check_select(p, 0x1000, "mflr", &[Reg(0)]).mnemonic, "mfspr");
        assert_eq!(check_select(p, 0x1000, "mtlr", &[Reg(0)]).mnemonic, "mtspr");
        assert_eq!(
            check_select(p, 0x1000, "MfCtr", &[Reg(3)]).mnemonic,
            "mfspr"
        );
        assert_eq!(
            check_select(p, 0x1000, "mtctr", &[Reg(3)]).mnemonic,
            "mtspr"
        );
        assert_eq!(
            check_select(p, 0x1000, "mfxer", &[Reg(3)]).mnemonic,
            "mfspr"
        );
        assert_eq!(
            check_select(p, 0x1000, "mtxer", &[Reg(3)]).mnemonic,
            "mtspr"
        );
        assert_eq!(check_select(p, 0x1000, "mftb", &[Reg(3)]).mnemonic, "mfspr");
        assert_eq!(
            check_select(p, 0x1000, "mftb", &[Reg(3), Imm(268)]).mnemonic,
            "mftb"
        );
        assert_eq!(
            check_select(p, 0x1000, "mfhdisr", &[Reg(3)]).mnemonic,
            "mfspr"
        );
        assert_eq!(
            check_select(p, 0x1000, "lwarx", &[Reg(3), idx(1, 4, 32)]).mnemonic,
            "lwarx"
        );
        assert_eq!(
            check_select(p, 0x1000, "lwarx", &[Reg(3), idx(1, 4, 32), Imm(1)]).mnemonic,
            "lwarx"
        );
        assert_eq!(
            check_select(
                p,
                0x1000,
                "fadd",
                &[fpr(1).unwrap(), fpr(2).unwrap(), fpr(3).unwrap()]
            )
            .mnemonic,
            "fadd"
        );
        assert_eq!(
            check_select(p, 0x1000, "mtfsf", &[Imm(0xff), fpr(1).unwrap()]).mnemonic,
            "mtfsf"
        );
    }

    // 64-bit, POWER10 prefixed, VMX, VSX, MMA, extended, system.
    for p in [p10, p10_le] {
        check_select(p, 0x1000, "cmpdi", &[Reg(3), Signed(0)]);
        check_select(p, 0x1000, "cmpldi", &[Reg(3), Imm(7)]);
        check_select(p, 0x1000, "cmpd", &[Reg(3), Reg(4)]);
        check_select(p, 0x1000, "cmpld", &[Reg(3), Reg(4)]);
        check_select(p, 0x1000, "tdi", &[Imm(31), Reg(3), Signed(0)]);
        check_select(p, 0x1000, "paddi", &[Reg(3), Reg(4), Signed(0x1_0000)]);
        check_select(p, 0x1000, "paddi", &[Reg(3), Reg(0), To(0x2000)]);
        check_select(p, 0x1000, "pld", &[Reg(3), mem(1, 0x10000, 64)]);
        check_select(p, 0x1000, "pld", &[Reg(3), pcrel(0x2040, 64)]);
        check_select(p, 0x1000, "pstd", &[Reg(3), mem(1, -0x100, 64)]);
        check_select(p, 0x1000, "plfs", &[fpr(1).unwrap(), pcrel(0x2000, 32)]);
        check_select(p, 0x1000, "plxv", &[vsr(34).unwrap(), pcrel(0x2000, 128)]);
        check_select(p, 0x1000, "xxspltiw", &[vsr(1).unwrap(), Imm(0x1234_5678)]);
        check_select(
            p,
            0x1000,
            "vaddubm",
            &[vr(1).unwrap(), vr(2).unwrap(), vr(3).unwrap()],
        );
        check_select(p, 0x1000, "vmr", &[vr(1).unwrap(), vr(2).unwrap()]);
        check_select(p, 0x1000, "vnot", &[vr(1).unwrap(), vr(2).unwrap()]);
        check_select(
            p,
            0x1000,
            "xvadddp",
            &[vsr(1).unwrap(), vsr(2).unwrap(), vsr(3).unwrap()],
        );
        check_select(p, 0x1000, "xxmr", &[vsr(1).unwrap(), vsr(2).unwrap()]);
        check_select(p, 0x1000, "xxlnot", &[vsr(1).unwrap(), vsr(2).unwrap()]);
        check_select(p, 0x1000, "xxsetaccz", &[mma::accumulator(0).unwrap()]);
        check_select(
            p,
            0x1000,
            "xvf32ger",
            &[
                mma::accumulator(0).unwrap(),
                vsr(4).unwrap(),
                vsr(5).unwrap(),
            ],
        );
        check_select(
            p,
            0x1000,
            "PmXvI16GeR2SpP",
            &[
                mma::accumulator(7).unwrap(),
                vsr(37).unwrap(),
                vsr(20).unwrap(),
                Imm(0x56),
                Imm(2),
            ],
        );
        check_select(p, 0x1000, "pnop", &[]);
        check_select(p, 0x1000, "bctar", &[Imm(20), Imm(0), Imm(0)]);
        check_select(p, 0x1000, "lnia", &[Reg(3)]);
        check_select(
            p,
            0x1000,
            "dadd",
            &[fpr(2).unwrap(), fpr(4).unwrap(), fpr(6).unwrap()],
        );
        check_select(
            p,
            0x1000,
            "xsaddqp",
            &[vr(1).unwrap(), vr(2).unwrap(), vr(3).unwrap()],
        );
        check_select(p, 0x1000, "lwat", &[Reg(4), mem(1, 0, 32), Imm(0)]);
        check_select(p, 0x1000, "stdat", &[Reg(4), mem(1, 0, 64), Imm(0)]);
        check_select(p, 0x1000, "mfmsr", &[Reg(3)]);
        check_select(p, 0x1000, "mtmsrd", &[Reg(3), Imm(0)]);
    }

    // VLE selection.
    let p_vle = PPC32.with_options(VLE);
    assert_eq!(check_select(p_vle, 0x1000, "se_nop", &[]).mnemonic, "se_or");
    assert_eq!(
        check_select(p_vle, 0x1000, "Se_AdD", &[Reg(3), Reg(4)]).mnemonic,
        "se_add"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "se_li", &[Reg(3), Imm(7)]).mnemonic,
        "se_li"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "se_lwz", &[Reg(3), mem(1, 8, 32)]).mnemonic,
        "se_lwz"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "se_beq", &[To(0x1008)]).mnemonic,
        "se_bc"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "se_blr", &[]).mnemonic,
        "se_blr"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_lwz", &[Reg(3), mem(1, 16, 32)]).mnemonic,
        "e_lwz"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_li", &[Reg(3), Signed(0x1234)]).mnemonic,
        "e_li"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_beq", &[Imm(1), To(0x1010)]).mnemonic,
        "e_bc"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_bdnz", &[To(0x1008)]).mnemonic,
        "e_bc"
    );
    assert_eq!(check_select(p_vle, 0x1000, "e_sc", &[]).mnemonic, "e_sc");
    assert_eq!(
        check_select(p_vle, 0x1000, "e_crmove", &[Imm(1), Imm(2)]).mnemonic,
        "e_cror"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_crclr", &[Imm(2)]).mnemonic,
        "e_crxor"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_rotlwi", &[Reg(3), Reg(4), Imm(5)]).mnemonic,
        "e_rlwinm"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_clrlwi", &[Reg(3), Reg(4), Imm(4)]).mnemonic,
        "e_rlwinm"
    );
    assert_eq!(
        check_select(p_vle, 0x1000, "e_clrrwi", &[Reg(3), Reg(4), Imm(4)]).mnemonic,
        "e_rlwinm"
    );

    // Unavailable forms return Err(Error::Profile).
    assert_eq!(
        select(p32, 0x1000, "ld", &[Reg(3), mem(1, 0, 64)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p32, 0x1000, "cmpdi", &[Reg(3), Signed(0)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p32, 0x1000, "cmpd", &[Reg(3), Reg(4)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p32, 0x1000, "tdi", &[Imm(31), Reg(3), Signed(0)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p64, 0x1000, "pld", &[Reg(3), mem(1, 0, 64)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p64, 0x1000, "paddi", &[Reg(3), Reg(4), Signed(1)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(
            p64,
            0x1000,
            "vaddubm",
            &[vr(1).unwrap(), vr(2).unwrap(), vr(3).unwrap()]
        ),
        Err(Error::Profile)
    );
    assert_eq!(
        select(
            p64.with_options(VMX),
            0x1000,
            "xvadddp",
            &[vsr(1).unwrap(), vsr(2).unwrap(), vsr(3).unwrap()]
        ),
        Err(Error::Profile)
    );
    assert_eq!(
        select(
            p64,
            0x1000,
            "xvf32ger",
            &[
                mma::accumulator(0).unwrap(),
                vsr(4).unwrap(),
                vsr(5).unwrap()
            ]
        ),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p64_le, 0x1000, "lmw", &[Reg(28), mem(1, 0, 128)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p32, 0x1000, "se_add", &[Reg(3), Reg(4)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p_vle, 0x1000, "add", &[Reg(3), Reg(4), Reg(5)]),
        Err(Error::Profile)
    );
    assert_eq!(
        select(p64, 0x1000, "no_such_opcode", &[]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(p10, 60, "paddi", &[Reg(3), Reg(4), Signed(16)]),
        Err(Error::Alignment)
    );
}

#[test]
fn live_llvm_mc_round_trip() {
    let llvm_mc = "/usr/lib/llvm-21/bin/llvm-mc";
    if !std::path::Path::new(llvm_mc).exists() {
        eprintln!("skipping live_llvm_mc_round_trip: {llvm_mc} missing");
        return;
    }
    let cases: &[(Profile, &str, &str, &[Operand<'_>])] = &[
        (PPC32, "powerpc", "addi", &[Reg(3), Reg(4), Signed(42)]),
        (PPC32, "powerpc", "li", &[Reg(3), Signed(-7)]),
        (PPC32, "powerpc", "mr", &[Reg(5), Reg(6)]),
        (PPC32, "powerpc", "nop", &[]),
        (PPC32, "powerpc", "blr", &[]),
        (PPC64, "powerpc64", "add", &[Reg(3), Reg(4), Reg(5)]),
        (PPC64, "powerpc64", "mflr", &[Reg(0)]),
        (PPC64, "powerpc64", "mtlr", &[Reg(0)]),
        (PPC64, "powerpc64", "lwsync", &[]),
        (
            PPC64.with_options(POWER10 | LITTLE_ENDIAN),
            "powerpc64le",
            "paddi",
            &[Reg(3), Reg(4), Signed(0x1_2345)],
        ),
        (
            PPC64.with_options(POWER10 | LITTLE_ENDIAN),
            "powerpc64le",
            "pld",
            &[
                Reg(5),
                Mem(Memory {
                    base: 1,
                    displacement: 0x10000,
                    width: 64,
                    ..Memory::default()
                }),
            ],
        ),
        (
            PPC64.with_options(POWER10 | LITTLE_ENDIAN),
            "powerpc64le",
            "pstd",
            &[
                Reg(5),
                Mem(Memory {
                    base: 1,
                    displacement: -64,
                    width: 64,
                    ..Memory::default()
                }),
            ],
        ),
        (
            PPC64.with_options(POWER10 | LITTLE_ENDIAN),
            "powerpc64le",
            "vaddubm",
            &[vr(1).unwrap(), vr(2).unwrap(), vr(3).unwrap()],
        ),
        (
            PPC64.with_options(POWER10 | LITTLE_ENDIAN),
            "powerpc64le",
            "xvadddp",
            &[vsr(1).unwrap(), vsr(2).unwrap(), vsr(3).unwrap()],
        ),
    ];

    for &(p, triple, name, ops) in cases {
        let i = check_select(p, 0x1000, name, ops);
        let mut raw = [0u8; 8];
        let n = encode(&i, 0x1000, &mut raw).unwrap();
        let hex_in = raw[..n]
            .iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut child = Command::new(llvm_mc)
            .args(["-disassemble", &format!("-triple={triple}"), "-mcpu=pwr10"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{hex_in}\n").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "llvm-mc failed on {triple} {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let asm_line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('.'))
            .unwrap_or_else(|| panic!("empty llvm-mc output for {name}: {text}"));

        // Reassemble llvm-mc's decoded line with llvm-mc and compare exact bytes!
        let mut asm_child = Command::new(llvm_mc)
            .args([
                "-show-encoding",
                &format!("-triple={triple}"),
                "-mcpu=pwr10",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        asm_child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{asm_line}\n").as_bytes())
            .unwrap();
        let asm_out = asm_child.wait_with_output().unwrap();
        assert!(
            asm_out.status.success(),
            "llvm-mc reassemble failed for `{asm_line}`: {}",
            String::from_utf8_lossy(&asm_out.stderr)
        );
        let enc_text = String::from_utf8_lossy(&asm_out.stdout);
        let enc_part = enc_text
            .split("encoding: [")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .unwrap_or_else(|| panic!("no encoding in llvm-mc output: {enc_text}"));
        let re_bytes: Vec<u8> = enc_part
            .split(',')
            .map(|tok| {
                let s = tok.trim();
                u8::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).unwrap()
            })
            .collect();
        assert_eq!(
            re_bytes.as_slice(),
            &raw[..n],
            "{triple} {name} (`{asm_line}`) bytes mismatch"
        );
    }
}
