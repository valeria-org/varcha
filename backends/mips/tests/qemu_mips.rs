//! Live QEMU user-mode execution tests for static ELF32/ELF64 binaries
//! assembled purely with `varcha_mips::select` and `varcha_mips::encode`.
#![cfg(all(feature = "asm", unix))]

use Operand::{Imm, Mem, Reg, Signed, Target as To};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use varcha_core::{Memory, Operand, Profile};
use varcha_mips::*;

fn mem(base: u16, displacement: i64) -> Operand<'static> {
    Mem(Memory {
        base,
        displacement,
        ..Default::default()
    })
}

fn emit_all(p: Profile, base: u64, seq: &[(&str, &[Operand<'_>])]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut ip = base;
    for &(mnem, ops) in seq {
        let inst = select(p, ip, mnem, ops)
            .unwrap_or_else(|e| panic!("{p:?} @{ip:#x} {mnem} {ops:?}: {e:?}"));
        let mut buf = [0u8; 4];
        let n = encode(&inst, ip, &mut buf).unwrap();
        code.extend_from_slice(&buf[..n]);
        ip = p.next_ip(ip, n as u64);
    }
    code
}

fn build_elf32(be: bool, entry: u32, code: &[u8]) -> Vec<u8> {
    let put16 = |buf: &mut Vec<u8>, v: u16| {
        buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let put32 = |buf: &mut Vec<u8>, v: u32| {
        buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let file_off = 0x1000u32;
    let total = file_off + code.len() as u32;
    let mut elf = Vec::with_capacity(total as usize);
    // ELF32 header (52 bytes)
    elf.extend_from_slice(b"\x7fELF\x01");
    elf.push(if be { 2 } else { 1 }); // ELFDATA2MSB / LSB
    elf.extend_from_slice(&[1, 0]); // version, OSABI
    elf.extend_from_slice(&[0; 8]); // padding
    put16(&mut elf, 2); // ET_EXEC
    put16(&mut elf, 8); // EM_MIPS
    put32(&mut elf, 1); // EV_CURRENT
    put32(&mut elf, entry); // e_entry
    put32(&mut elf, 52); // e_phoff
    put32(&mut elf, 0); // e_shoff
    put32(&mut elf, 0x7000_1001); // e_flags: MIPS32R2 | O32 | NOREORDER
    put16(&mut elf, 52); // e_ehsize
    put16(&mut elf, 32); // e_phentsize
    put16(&mut elf, 1); // e_phnum
    put16(&mut elf, 0); // e_shentsize
    put16(&mut elf, 0); // e_shnum
    put16(&mut elf, 0); // e_shstrndx
    // Program header (32 bytes): PT_LOAD R|X
    put32(&mut elf, 1); // PT_LOAD
    put32(&mut elf, 0); // p_offset
    put32(&mut elf, entry - file_off); // p_vaddr
    put32(&mut elf, entry - file_off); // p_paddr
    put32(&mut elf, total); // p_filesz
    put32(&mut elf, total); // p_memsz
    put32(&mut elf, 5); // PF_R | PF_X
    put32(&mut elf, 0x1000); // p_align
    elf.resize(file_off as usize, 0);
    elf.extend_from_slice(code);
    elf
}

fn build_elf64(be: bool, entry: u64, code: &[u8]) -> Vec<u8> {
    let put16 = |buf: &mut Vec<u8>, v: u16| {
        buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let put32 = |buf: &mut Vec<u8>, v: u32| {
        buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let put64 = |buf: &mut Vec<u8>, v: u64| {
        buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let file_off = 0x1000u64;
    let total = file_off + code.len() as u64;
    let mut elf = Vec::with_capacity(total as usize);
    // ELF64 header (64 bytes)
    elf.extend_from_slice(b"\x7fELF\x02");
    elf.push(if be { 2 } else { 1 });
    elf.extend_from_slice(&[1, 0]);
    elf.extend_from_slice(&[0; 8]);
    put16(&mut elf, 2); // ET_EXEC
    put16(&mut elf, 8); // EM_MIPS
    put32(&mut elf, 1); // EV_CURRENT
    put64(&mut elf, entry);
    put64(&mut elf, 64); // e_phoff
    put64(&mut elf, 0); // e_shoff
    put32(&mut elf, 0x8000_0001); // e_flags: MIPS64R2 | N64 | NOREORDER
    put16(&mut elf, 64); // e_ehsize
    put16(&mut elf, 56); // e_phentsize
    put16(&mut elf, 1); // e_phnum
    put16(&mut elf, 0);
    put16(&mut elf, 0);
    put16(&mut elf, 0);
    // Program header (56 bytes): PT_LOAD R|X
    put32(&mut elf, 1); // PT_LOAD
    put32(&mut elf, 5); // PF_R | PF_X
    put64(&mut elf, 0); // p_offset
    put64(&mut elf, entry - file_off); // p_vaddr
    put64(&mut elf, entry - file_off); // p_paddr
    put64(&mut elf, total); // p_filesz
    put64(&mut elf, total); // p_memsz
    put64(&mut elf, 0x1000); // p_align
    elf.resize(file_off as usize, 0);
    elf.extend_from_slice(code);
    elf
}

fn run_qemu(bin_name: &str, elf: &[u8]) -> i32 {
    let dir = std::env::temp_dir().join(format!("varcha-mips-{bin_name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("prog");
    std::fs::write(&path, elf).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    let status = Command::new(bin_name).arg(&path).status().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    status.code().expect("exit code")
}

#[test]
fn qemu_mips32_o32_be_and_le() {
    let base = 0x0040_1000u64;
    // Compute: 20 + 25 = 45, store/load via stack, branch with delay slot adding 3 -> exit(48).
    let program: &[(&str, &[Operand<'_>])] = &[
        ("addiu", &[Reg(29), Reg(29), Signed(-16)]),
        ("li", &[Reg(8), Signed(20)]),
        ("li", &[Reg(9), Signed(25)]),
        ("addu", &[Reg(10), Reg(8), Reg(9)]),
        ("sw", &[Reg(10), mem(29, 0)]),
        ("lw", &[Reg(4), mem(29, 0)]),
        ("bne", &[Reg(4), Reg(0), To(base + 36)]),
        ("addiu", &[Reg(4), Reg(4), Signed(3)]), // delay slot: 45 + 3 = 48
        ("li", &[Reg(4), Signed(99)]),           // skipped
        ("li", &[Reg(2), Signed(4001)]),         // SYS_exit (O32)
        ("syscall", &[]),
    ];
    for (bin, be) in [("qemu-mips", true), ("qemu-mipsel", false)] {
        let p = if be {
            MIPS32.with_options(BIG_ENDIAN)
        } else {
            MIPS32
        };
        let code = emit_all(p, base, program);
        let elf = build_elf32(be, base as u32, &code);
        assert_eq!(run_qemu(bin, &elf), 48, "{bin}");
    }
}

#[test]
fn qemu_mips64_n64_be_and_le() {
    let base = 0x0040_1000u64;
    // Compute: (1 << 32) | 42, shift right 32, add 30 -> 31, store/load via stack, branch + delay slot adding 11 -> exit(42).
    let program: &[(&str, &[Operand<'_>])] = &[
        ("daddiu", &[Reg(29), Reg(29), Signed(-16)]),
        ("daddiu", &[Reg(8), Reg(0), Signed(1)]),
        ("dsll32", &[Reg(8), Reg(8), Imm(0)]),
        ("dsrl32", &[Reg(8), Reg(8), Imm(0)]),
        ("daddiu", &[Reg(9), Reg(0), Signed(30)]),
        ("daddu", &[Reg(10), Reg(8), Reg(9)]),
        ("sd", &[Reg(10), mem(29, 0)]),
        ("ld", &[Reg(4), mem(29, 0)]),
        ("bne", &[Reg(4), Reg(0), To(base + 44)]),
        ("daddiu", &[Reg(4), Reg(4), Signed(11)]), // delay slot: 31 + 11 = 42
        ("daddiu", &[Reg(4), Reg(0), Signed(99)]), // skipped
        ("daddiu", &[Reg(2), Reg(0), Signed(5058)]), // SYS_exit (N64)
        ("syscall", &[]),
    ];
    for (bin, be) in [("qemu-mips64", true), ("qemu-mips64el", false)] {
        let p = if be {
            MIPS64.with_options(BIG_ENDIAN)
        } else {
            MIPS64
        };
        let code = emit_all(p, base, program);
        let elf = build_elf64(be, base, &code);
        assert_eq!(run_qemu(bin, &elf), 42, "{bin}");
    }
}
