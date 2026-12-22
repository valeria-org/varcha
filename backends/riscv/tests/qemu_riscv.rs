//! End-to-end execution tests: assemble RV32 and RV64 programs with
//! `varcha-riscv`, wrap in minimal ELF32/ELF64 headers with a single `PT_LOAD`,
//! and execute under `/usr/bin/qemu-riscv32` and `/usr/bin/qemu-riscv64`.

#![cfg(all(feature = "asm", unix))]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use varcha_core::{Operand, Profile};
use varcha_riscv::*;

fn emit_all(profile: Profile, base: u64, ops: &[(&str, &[Operand<'_>])]) -> Vec<u8> {
    let mut code = Vec::new();
    for &(name, args) in ops {
        let ip = base + code.len() as u64;
        let inst = select(profile, ip, name, args)
            .unwrap_or_else(|e| panic!("select `{name}` failed at {ip:#x}: {e:?}"));
        let mut buf = [0u8; 4];
        let n = encode(&inst, ip, &mut buf).unwrap();
        code.extend_from_slice(&buf[..n]);
    }
    code
}

fn build_elf32(entry: u32, code: &[u8]) -> Vec<u8> {
    // 52-byte ELF32 header + 32-byte PHDR + padding to offset 0x1000
    let load_vaddr = entry;
    let file_off = 0x1000u32;
    let mut elf = vec![0u8; file_off as usize + code.len()];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1; // ELFCLASS32
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..28].copy_from_slice(&entry.to_le_bytes());
    elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    elf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD (RX)
    let ph = 52usize;
    let filesz = code.len() as u32;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&file_off.to_le_bytes());
    elf[ph + 8..ph + 12].copy_from_slice(&load_vaddr.to_le_bytes());
    elf[ph + 12..ph + 16].copy_from_slice(&load_vaddr.to_le_bytes());
    elf[ph + 16..ph + 20].copy_from_slice(&filesz.to_le_bytes());
    elf[ph + 20..ph + 24].copy_from_slice(&filesz.to_le_bytes());
    elf[ph + 24..ph + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[ph + 28..ph + 32].copy_from_slice(&0x1000u32.to_le_bytes());

    elf[file_off as usize..].copy_from_slice(code);
    elf
}

fn build_elf64(entry: u64, code: &[u8]) -> Vec<u8> {
    // 64-byte ELF64 header + 56-byte PHDR + padding to offset 0x1000
    let file_off = 0x1000u64;
    let mut elf = vec![0u8; file_off as usize + code.len()];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD (RX)
    let ph = 64usize;
    let filesz = code.len() as u64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[ph + 8..ph + 16].copy_from_slice(&file_off.to_le_bytes());
    elf[ph + 16..ph + 24].copy_from_slice(&entry.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&entry.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&filesz.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&filesz.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[file_off as usize..].copy_from_slice(code);
    elf
}

fn run_qemu(bin: &str, name: &str, elf: &[u8]) -> i32 {
    let dir =
        std::env::temp_dir().join(format!("varcha-riscv-qemu-{}-{}", std::process::id(), name));
    std::fs::write(&dir, elf).unwrap();
    let mut perms = std::fs::metadata(&dir).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&dir, perms).unwrap();
    let status = Command::new(bin).arg(&dir).status().unwrap();
    let _ = std::fs::remove_file(&dir);
    status.code().unwrap_or(-1)
}

#[test]
fn qemu_riscv64_executes_assembled_program() {
    let qemu = "/usr/bin/qemu-riscv64";
    if !Path::new(qemu).exists() {
        return;
    }
    let base = 0x1_0000u64;
    let mut code = Vec::new();
    let emit_one = |code: &mut Vec<u8>, name: &str, args: &[Operand<'_>]| {
        let ip = base + code.len() as u64;
        let inst = select(RV64, ip, name, args).unwrap();
        let mut buf = [0u8; 4];
        let n = encode(&inst, ip, &mut buf).unwrap();
        code.extend_from_slice(&buf[..n]);
    };
    emit_one(&mut code, "li", &[Operand::Reg(REG_A0), Operand::Signed(6)]);
    emit_one(&mut code, "li", &[Operand::Reg(REG_A1), Operand::Signed(7)]);
    emit_one(
        &mut code,
        "mul",
        &[
            Operand::Reg(REG_A2),
            Operand::Reg(REG_A0),
            Operand::Reg(REG_A1),
        ],
    ); // 42
    // Use auipc_addi to load address of constant 11 at base + 0x100
    let target = base + 0x100;
    let ip_pair = base + code.len() as u64;
    let [auipc, addi] = auipc_addi(RV64, ip_pair, REG_A3, target).unwrap();
    for (k, inst) in [auipc, addi].iter().enumerate() {
        let mut buf = [0u8; 4];
        let n = encode(inst, ip_pair + (k as u64 * 4), &mut buf).unwrap();
        code.extend_from_slice(&buf[..n]);
    }
    emit_one(
        &mut code,
        "lbu",
        &[
            Operand::Reg(REG_A4),
            Operand::Mem(varcha_core::Memory {
                base: REG_A3,
                displacement: 0,
                width: 8,
                ..varcha_core::Memory::default()
            }),
        ],
    );
    emit_one(
        &mut code,
        "add",
        &[
            Operand::Reg(REG_A0),
            Operand::Reg(REG_A2),
            Operand::Reg(REG_A4),
        ],
    ); // 42 + 11 = 53
    // Linux RISC-V exit syscall = 93
    emit_one(
        &mut code,
        "li",
        &[Operand::Reg(REG_A7), Operand::Signed(93)],
    );
    emit_one(&mut code, "ecall", &[]);

    assert!(code.len() <= 0x100);
    code.resize(0x100, 0);
    code.push(11);

    let elf = build_elf64(base, &code);
    assert_eq!(run_qemu(qemu, "rv64", &elf), 53);
}

#[test]
fn qemu_riscv32_executes_assembled_program() {
    let qemu = "/usr/bin/qemu-riscv32";
    if !Path::new(qemu).exists() {
        return;
    }
    let base = 0x1_0000u64;
    let code = emit_all(
        RV32,
        base,
        &[
            ("li", &[Operand::Reg(REG_A0), Operand::Signed(19)]),
            ("li", &[Operand::Reg(REG_A1), Operand::Signed(23)]),
            (
                "add",
                &[
                    Operand::Reg(REG_A0),
                    Operand::Reg(REG_A0),
                    Operand::Reg(REG_A1),
                ],
            ), // 42
            ("li", &[Operand::Reg(REG_A7), Operand::Signed(93)]), // SYS_exit
            ("ecall", &[]),
        ],
    );
    let elf = build_elf32(base as u32, &code);
    assert_eq!(run_qemu(qemu, "rv32", &elf), 42);
}
