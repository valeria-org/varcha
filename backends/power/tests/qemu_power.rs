//! Live QEMU 10.2.1 execution tests using static ELF32 BE, ELF64 BE (ELFv2),
//! and ELF64 LE (ELFv2 + POWER10 prefixed) binaries assembled with `varcha-power`.
#![cfg(all(feature = "asm", unix))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use varcha_core::{
    Memory,
    Operand::{self, Mem, Reg, Signed, Target as To},
    Profile,
};
use varcha_power::{LITTLE_ENDIAN, POWER10, PPC32, PPC64, encode, select};

fn mem(base: u16, displacement: i64, width: u16) -> Operand<'static> {
    Mem(Memory {
        base,
        displacement,
        width,
        ..Memory::default()
    })
}

fn emit(buf: &mut Vec<u8>, p: Profile, base: u64, name: &str, ops: &[Operand<'_>]) {
    let ip = base + buf.len() as u64;
    let i = select(p, ip, name, ops)
        .unwrap_or_else(|e| panic!("select({p:?}, 0x{ip:x}, {name}, {ops:?}) failed: {e:?}"));
    let mut tmp = [0u8; 8];
    let n = encode(&i, ip, &mut tmp).unwrap();
    buf.extend_from_slice(&tmp[..n]);
}

fn build_elf32_be(code: &[u8], vaddr: u32) -> Vec<u8> {
    let header_size = 52u32 + 32;
    let code_offset = 0x100u32;
    let filesz = code_offset + code.len() as u32;
    let entry = vaddr + code_offset;
    let mut elf = vec![0u8; filesz as usize];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 1; // ELFCLASS32
    elf[5] = 2; // ELFDATA2MSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&20u16.to_be_bytes()); // EM_PPC
    elf[20..24].copy_from_slice(&1u32.to_be_bytes()); // EV_CURRENT
    elf[24..28].copy_from_slice(&entry.to_be_bytes());
    elf[28..32].copy_from_slice(&52u32.to_be_bytes()); // e_phoff
    elf[40..42].copy_from_slice(&52u16.to_be_bytes()); // e_ehsize
    elf[42..44].copy_from_slice(&32u16.to_be_bytes()); // e_phentsize
    elf[44..46].copy_from_slice(&1u16.to_be_bytes()); // e_phnum
    let _ = header_size;
    // PT_LOAD
    let ph = 52;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_be_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&0u32.to_be_bytes()); // p_offset
    elf[ph + 8..ph + 12].copy_from_slice(&vaddr.to_be_bytes()); // p_vaddr
    elf[ph + 12..ph + 16].copy_from_slice(&vaddr.to_be_bytes()); // p_paddr
    elf[ph + 16..ph + 20].copy_from_slice(&filesz.to_be_bytes()); // p_filesz
    elf[ph + 20..ph + 24].copy_from_slice(&filesz.to_be_bytes()); // p_memsz
    elf[ph + 24..ph + 28].copy_from_slice(&5u32.to_be_bytes()); // PF_R | PF_X
    elf[ph + 28..ph + 32].copy_from_slice(&0x10000u32.to_be_bytes()); // p_align
    elf[code_offset as usize..].copy_from_slice(code);
    elf
}

fn build_elf64(code: &[u8], vaddr: u64, little_endian: bool) -> Vec<u8> {
    let code_offset = 0x100u64;
    let filesz = code_offset + code.len() as u64;
    let entry = vaddr + code_offset;
    let mut elf = vec![0u8; filesz as usize];
    let w16 = |dst: &mut [u8], v: u16| {
        dst.copy_from_slice(&if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };
    let w32 = |dst: &mut [u8], v: u32| {
        dst.copy_from_slice(&if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };
    let w64 = |dst: &mut [u8], v: u64| {
        dst.copy_from_slice(&if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    };
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = if little_endian { 1 } else { 2 };
    elf[6] = 1; // EV_CURRENT
    w16(&mut elf[16..18], 2); // ET_EXEC
    w16(&mut elf[18..20], 21); // EM_PPC64
    w32(&mut elf[20..24], 1); // EV_CURRENT
    w64(&mut elf[24..32], entry);
    w64(&mut elf[32..40], 64); // e_phoff
    w32(&mut elf[48..52], 2); // e_flags = EF_PPC64_ABI_ELFV2 (direct entry)
    w16(&mut elf[52..54], 64); // e_ehsize
    w16(&mut elf[54..56], 56); // e_phentsize
    w16(&mut elf[56..58], 1); // e_phnum
    let ph = 64;
    w32(&mut elf[ph..ph + 4], 1); // PT_LOAD
    w32(&mut elf[ph + 4..ph + 8], 5); // PF_R | PF_X
    w64(&mut elf[ph + 8..ph + 16], 0); // p_offset
    w64(&mut elf[ph + 16..ph + 24], vaddr); // p_vaddr
    w64(&mut elf[ph + 24..ph + 32], vaddr); // p_paddr
    w64(&mut elf[ph + 32..ph + 40], filesz); // p_filesz
    w64(&mut elf[ph + 40..ph + 48], filesz); // p_memsz
    w64(&mut elf[ph + 48..ph + 56], 0x10000); // p_align
    elf[code_offset as usize..].copy_from_slice(code);
    elf
}

fn run_qemu(qemu: &str, extra_args: &[&str], tag: &str, elf: &[u8]) -> Option<i32> {
    if !Path::new(qemu).exists() {
        eprintln!("skipping {tag}: {qemu} not installed");
        return None;
    }
    let path = std::env::temp_dir().join(format!("varcha_power_{tag}_{}.elf", std::process::id()));
    fs::write(&path, elf).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    let status = Command::new(qemu)
        .args(extra_args)
        .arg(&path)
        .status()
        .unwrap();
    let _ = fs::remove_file(&path);
    status.code()
}

#[test]
fn qemu_ppc32_be() {
    let base = 0x1000_0100u64;
    let p = PPC32;
    let mut code = Vec::new();
    // _start: compute ((10 + 17) * 2 - 12) = 42 via bl helper + stack stw/lwz
    emit(&mut code, p, base, "stwu", &[Reg(1), mem(1, -64, 32)]);
    emit(&mut code, p, base, "li", &[Reg(3), Signed(10)]);
    emit(&mut code, p, base, "li", &[Reg(4), Signed(17)]);
    emit(&mut code, p, base, "bl", &[To(base + 0x24)]); // helper at +0x24
    emit(&mut code, p, base, "stw", &[Reg(3), mem(1, 16, 32)]);
    emit(&mut code, p, base, "lwz", &[Reg(5), mem(1, 16, 32)]);
    emit(&mut code, p, base, "addi", &[Reg(3), Reg(5), Signed(-12)]);
    emit(&mut code, p, base, "li", &[Reg(0), Signed(1)]); // SYS_exit
    emit(&mut code, p, base, "sc", &[]);
    assert_eq!(code.len(), 0x24);
    // helper: r3 = (r3 + r4) + (r3 + r4) = 54
    emit(&mut code, p, base, "add", &[Reg(3), Reg(3), Reg(4)]);
    emit(&mut code, p, base, "add", &[Reg(3), Reg(3), Reg(3)]);
    emit(&mut code, p, base, "blr", &[]);

    let elf = build_elf32_be(&code, 0x1000_0000);
    if let Some(exit) = run_qemu("/usr/bin/qemu-ppc", &[], "ppc32_be", &elf) {
        assert_eq!(exit, 42);
    }
}

#[test]
fn qemu_ppc64_be_elfv2() {
    let base = 0x1000_0100u64;
    let p = PPC64;
    let mut code = Vec::new();
    // _start: compute (20 + 9) * 2 - 1 = 57 via bl helper + std/ld
    emit(&mut code, p, base, "stdu", &[Reg(1), mem(1, -64, 64)]);
    emit(&mut code, p, base, "li", &[Reg(3), Signed(20)]);
    emit(&mut code, p, base, "li", &[Reg(4), Signed(9)]);
    emit(&mut code, p, base, "bl", &[To(base + 0x24)]);
    emit(&mut code, p, base, "std", &[Reg(3), mem(1, 32, 64)]);
    emit(&mut code, p, base, "ld", &[Reg(5), mem(1, 32, 64)]);
    emit(&mut code, p, base, "addi", &[Reg(3), Reg(5), Signed(-1)]);
    emit(&mut code, p, base, "li", &[Reg(0), Signed(1)]); // SYS_exit
    emit(&mut code, p, base, "sc", &[]);
    assert_eq!(code.len(), 0x24);
    emit(&mut code, p, base, "add", &[Reg(3), Reg(3), Reg(4)]);
    emit(&mut code, p, base, "add", &[Reg(3), Reg(3), Reg(3)]);
    emit(&mut code, p, base, "blr", &[]);

    let elf = build_elf64(&code, 0x1000_0000, false);
    if let Some(exit) = run_qemu("/usr/bin/qemu-ppc64", &[], "ppc64_be", &elf) {
        assert_eq!(exit, 57);
    }
}

#[test]
fn qemu_ppc64le_power10_prefixed() {
    let base = 0x1000_0100u64;
    let p = PPC64.with_options(POWER10 | LITTLE_ENDIAN);
    let mut code = Vec::new();
    // Exercise 8-byte POWER10 prefixed paddi, pstd, pld + bl/blr + SYS_exit.
    // Code starts at 0x1000_0100 (64-byte aligned).
    emit(&mut code, p, base, "stdu", &[Reg(1), mem(1, -128, 64)]); // +0x00 (4B)
    emit(&mut code, p, base, "li", &[Reg(4), Signed(10)]); // +0x04 (4B)
    emit(
        &mut code,
        p,
        base,
        "paddi",
        &[Reg(3), Reg(4), Signed(0x1_0000)],
    ); // +0x08 (8B)
    emit(&mut code, p, base, "pstd", &[Reg(3), mem(1, 32, 64)]); // +0x10 (8B)
    emit(&mut code, p, base, "pld", &[Reg(5), mem(1, 32, 64)]); // +0x18 (8B)
    emit(
        &mut code,
        p,
        base,
        "paddi",
        &[Reg(3), Reg(5), Signed(-0x1_0000 + 63)],
    ); // +0x20 (8B) -> 73
    emit(&mut code, p, base, "bl", &[To(base + 0x38)]); // +0x28 (4B)
    emit(&mut code, p, base, "li", &[Reg(0), Signed(1)]); // +0x2c (4B) SYS_exit
    emit(&mut code, p, base, "sc", &[]); // +0x30 (4B)
    emit(&mut code, p, base, "nop", &[]); // +0x34 (4B)
    assert_eq!(code.len(), 0x38);
    // helper at +0x38: no-op return preserving r3 = 73
    emit(&mut code, p, base, "mr", &[Reg(3), Reg(3)]);
    emit(&mut code, p, base, "blr", &[]);

    let elf = build_elf64(&code, 0x1000_0000, true);
    if let Some(exit) = run_qemu(
        "/usr/bin/qemu-ppc64le",
        &["-cpu", "power10"],
        "ppc64le_p10",
        &elf,
    ) {
        assert_eq!(exit, 73);
    }
}
