//! Live Linux ARM32 execution test under `/usr/bin/qemu-arm`.
//!
//! Emits a minimal static ELF32 executable solely from `varcha-arm`-encoded
//! A32, 16-bit Thumb, wide T32, IT-predicated arithmetic/flags and `BX`
//! interworking instructions, runs it under QEMU user-mode emulation, and
//! checks both `varcha-arm` architectural effects and the process exit code.
#![cfg(feature = "asm")]

use std::process::Command;
use varcha_arm::*;
use varcha_core::{
    Flow,
    Operand::{Imm, Reg},
    State,
};

const BASE_VADDR: u32 = 0x0001_0000;
const HDR_LEN: u32 = 52 + 32; // ELF32 header + one PT_LOAD program header
const ENTRY: u32 = BASE_VADDR + HDR_LEN;

fn emit_a32(
    code: &mut Vec<u8>,
    ip: u32,
    spec: A32Data,
    cc: Condition32,
) -> varcha_core::Instruction<'static> {
    let i = spec.assemble(A32, u64::from(ip), cc).unwrap();
    let mut buf = [0u8; 4];
    let n = encode(&i, u64::from(ip), &mut buf).unwrap();
    assert_eq!(n, 4);
    let (check, _) = decode(A32, &buf, u64::from(ip), State::default(), true).unwrap();
    assert_eq!(check.effects, i.effects);
    code.extend_from_slice(&buf);
    i
}

fn emit_a32_raw_checked(
    code: &mut Vec<u8>,
    ip: u32,
    word: u32,
) -> varcha_core::Instruction<'static> {
    let b = word.to_le_bytes();
    let (i, _) = decode(A32, &b, u64::from(ip), State::default(), true).unwrap();
    let ex = exact(&i).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(encode(&ex, u64::from(ip), &mut buf), Ok(4));
    assert_eq!(buf, b);
    code.extend_from_slice(&buf);
    ex
}

fn emit_thumb(
    code: &mut Vec<u8>,
    ip: u32,
    state: State,
    ins: &varcha_core::Instruction<'_>,
) -> (usize, State) {
    let mut buf = [0u8; 4];
    let n = encode(ins, u64::from(ip), &mut buf).unwrap();
    let (check, next) = decode(THUMB, &buf[..n], u64::from(ip), state, true).unwrap();
    assert_eq!(check.effects, ins.effects);
    assert_eq!(predicate_state(&check), state);
    code.extend_from_slice(&buf[..n]);
    (n, next)
}

fn build_elf(code: &[u8]) -> Vec<u8> {
    let filesz = HDR_LEN + code.len() as u32;
    let mut elf = Vec::with_capacity(filesz as usize);
    // ELF32 header (52 bytes)
    elf.extend_from_slice(b"\x7fELF");
    elf.extend_from_slice(&[1, 1, 1, 0]); // ELFCLASS32, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE
    elf.extend_from_slice(&[0u8; 8]); // padding
    elf.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    elf.extend_from_slice(&40u16.to_le_bytes()); // e_machine = EM_ARM
    elf.extend_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    elf.extend_from_slice(&ENTRY.to_le_bytes()); // e_entry
    elf.extend_from_slice(&52u32.to_le_bytes()); // e_phoff
    elf.extend_from_slice(&0u32.to_le_bytes()); // e_shoff
    elf.extend_from_slice(&0x0500_0400u32.to_le_bytes()); // e_flags: EF_ARM_EABI_VER5 | SOFT_FLOAT
    elf.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf.extend_from_slice(&32u16.to_le_bytes()); // e_phentsize
    elf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    assert_eq!(elf.len(), 52);

    // PT_LOAD program header (32 bytes)
    elf.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    elf.extend_from_slice(&0u32.to_le_bytes()); // p_offset
    elf.extend_from_slice(&BASE_VADDR.to_le_bytes()); // p_vaddr
    elf.extend_from_slice(&BASE_VADDR.to_le_bytes()); // p_paddr
    elf.extend_from_slice(&filesz.to_le_bytes()); // p_filesz
    elf.extend_from_slice(&filesz.to_le_bytes()); // p_memsz
    elf.extend_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
    elf.extend_from_slice(&0x1000u32.to_le_bytes()); // p_align
    assert_eq!(elf.len(), HDR_LEN as usize);

    elf.extend_from_slice(code);
    elf
}

#[test]
#[ignore = "Requires /usr/bin/qemu-arm"]
fn qemu_arm32_executes_a32_thumb16_t32_it_and_bx() {
    let mut code = Vec::new();
    let mov_imm = |rd, imm| A32Data {
        op: A32Op::Mov,
        set_flags: false,
        rd: Some(rd),
        rn: None,
        rhs: A32Rhs::Immediate(imm),
    };
    let bin_imm = |op, set_flags, rd, rn, imm| A32Data {
        op,
        set_flags,
        rd,
        rn: Some(rn),
        rhs: A32Rhs::Immediate(imm),
    };

    // --- Section 1: A32 arithmetic, flags, conditional execution, BX -> Thumb ---
    let mut ip = ENTRY;
    emit_a32(&mut code, ip, mov_imm(0, 10), Condition32::Al);
    ip += 4;
    emit_a32(&mut code, ip, mov_imm(1, 10), Condition32::Al);
    ip += 4;
    let subs = emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Sub, true, Some(2), 0, 10),
        Condition32::Al,
    );
    assert_eq!(subs.effects.written & NZCV, NZCV);
    ip += 4;
    let addeq = emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Add, false, Some(4), 0, 7),
        Condition32::Eq,
    );
    assert_eq!(condition(&addeq), Some(0));
    assert_eq!(addeq.effects.read & ZF, ZF);
    ip += 4; // r4 = 17 (taken)
    let addne = emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Add, false, Some(4), 0, 99),
        Condition32::Ne,
    );
    assert_eq!(condition(&addne), Some(1));
    ip += 4; // skipped (r4 stays 17)
    emit_a32(&mut code, ip, mov_imm(5, 3), Condition32::Al);
    ip += 4;
    let adds = emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Add, true, Some(5), 5, 5),
        Condition32::Al,
    );
    assert_eq!(adds.effects.written & NZCV, NZCV);
    ip += 4; // r5 = 8

    // adr r6, thumb_entry (3 instructions ahead = 12 bytes, PC = ip + 8 => offset = 4)
    // Wait: we emit: add r6, pc, #4; orr r6, r6, #1; bx r6 (12 bytes total -> thumb_entry at ip + 12)
    let adr_to_thumb = adr32(A32, u64::from(ip), Condition32::Al, 6, ip + 12).unwrap();
    let mut b4 = [0u8; 4];
    assert_eq!(encode(&adr_to_thumb, u64::from(ip), &mut b4), Ok(4));
    code.extend_from_slice(&b4);
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Orr, false, Some(6), 6, 1),
        Condition32::Al,
    );
    ip += 4;
    let (bx_to_thumb, _) = branch32::Op::Bx
        .assemble(
            A32,
            u64::from(ip),
            Condition32::Al,
            State::default(),
            Reg(6),
        )
        .unwrap();
    assert_ne!(bx_to_thumb.modifiers & INTERWORK, 0);
    assert_eq!(bx_to_thumb.flow, Flow::Indirect);
    assert_eq!(encode(&bx_to_thumb, u64::from(ip), &mut b4), Ok(4));
    code.extend_from_slice(&b4);
    ip += 4;

    // --- Section 2: Thumb16 + IT block mixing Thumb16 and wide T32 + BX -> A32 ---
    let thumb_start = ip;
    assert_eq!(thumb_start & 3, 0);
    let mut st = State::default();

    // movs r0, #20 (Thumb16)
    let (ins, next) = thumb16::Op::MovImm
        .assemble(
            THUMB,
            u64::from(ip),
            Condition32::Al,
            st,
            &[Reg(0), Imm(20)],
        )
        .unwrap();
    assert_eq!(ins.effects.written & (NF | ZF), NF | ZF);
    let (n, next2) = emit_thumb(&mut code, ip, st, &ins);
    assert_eq!((n, next), (2, next2));
    ip += n as u32;
    st = next2;

    // adds r0, r0, #5 (Thumb16 -> r0 = 25)
    let (ins, next) = thumb16::Op::AddImm8
        .assemble(THUMB, u64::from(ip), Condition32::Al, st, &[Reg(0), Imm(5)])
        .unwrap();
    let (n, next2) = emit_thumb(&mut code, ip, st, &ins);
    assert_eq!((n, next), (2, next2));
    ip += n as u32;
    st = next2;

    // cmp r0, #25 (Thumb16 -> sets Z=1, C=1)
    let (ins, next) = thumb16::Op::CmpImm
        .assemble(
            THUMB,
            u64::from(ip),
            Condition32::Al,
            st,
            &[Reg(0), Imm(25)],
        )
        .unwrap();
    assert_eq!(ins.effects.written & NZCV, NZCV);
    let (n, next2) = emit_thumb(&mut code, ip, st, &ins);
    assert_eq!((n, next), (2, next2));
    ip += n as u32;
    st = next2;

    // itee eq (first cond=EQ (0), mask for TEE: T=0, E=1, E=1, stop=1 => 0b0110 = 6)
    // Verify via decode!
    let it_word = 0xbf0eu16.to_le_bytes();
    let (it_ins, it_next) = decode(THUMB, &it_word, u64::from(ip), st, true).unwrap();
    assert_eq!(it_ins.code, thumb16::Op::It.code());
    assert_eq!(it_next, State { a: 0x0e, b: 0 });
    let (n, next2) = emit_thumb(&mut code, ip, st, &it_ins);
    assert_eq!((n, next2), (2, it_next));
    ip += n as u32;
    st = next2;

    // Slot 1 (EQ, taken): wide T32 add.w r7, r0, #12 -> r7 = 37
    let slot1 = thumb_imm::assemble(
        THUMB,
        u64::from(ip),
        st,
        thumb_imm::Op::Add,
        &[Reg(7), Reg(0), Imm(12)],
    )
    .unwrap();
    assert_eq!(condition(&slot1), Some(0));
    assert_eq!(slot1.effects.written, 0);
    let (n, next2) = emit_thumb(&mut code, ip, st, &slot1);
    assert_eq!(n, 4);
    ip += n as u32;
    st = next2;

    // Slot 2 (NE, skipped): 16-bit mov r7, #99 (does NOT touch flags inside IT!)
    let (slot2, next) = thumb16::Op::MovImm
        .assemble(
            THUMB,
            u64::from(ip),
            Condition32::Al,
            st,
            &[Reg(7), Imm(99)],
        )
        .unwrap();
    assert_eq!(condition(&slot2), Some(1));
    assert_eq!(slot2.effects.written, 0);
    let (n, next2) = emit_thumb(&mut code, ip, st, &slot2);
    assert_eq!((n, next), (2, next2));
    ip += n as u32;
    st = next2;

    // Slot 3 (NE, skipped): wide T32 sub.w r4, r4, #10 -> r4 stays 17
    let slot3 = thumb_imm::assemble(
        THUMB,
        u64::from(ip),
        st,
        thumb_imm::Op::Sub,
        &[Reg(4), Reg(4), Imm(10)],
    )
    .unwrap();
    assert_eq!(condition(&slot3), Some(1));
    let (n, next2) = emit_thumb(&mut code, ip, st, &slot3);
    assert_eq!(n, 4);
    assert_eq!(next2, State::default());
    ip += n as u32;
    st = next2;

    // Wide T32 movw r3, #0x1234; addw r3, r3, #0x11 -> r3 = 0x1245
    let movw = thumb_imm::assemble(
        THUMB,
        u64::from(ip),
        st,
        thumb_imm::Op::Movw,
        &[Reg(3), Imm(0x1234)],
    )
    .unwrap();
    let (n, st2) = emit_thumb(&mut code, ip, st, &movw);
    assert_eq!(n, 4);
    ip += n as u32;
    st = st2;

    let addw = thumb_imm::assemble(
        THUMB,
        u64::from(ip),
        st,
        thumb_imm::Op::Addw,
        &[Reg(3), Reg(3), Imm(0x11)],
    )
    .unwrap();
    let (n, st2) = emit_thumb(&mut code, ip, st, &addw);
    assert_eq!(n, 4);
    ip += n as u32;
    st = st2;

    // Compute exact 4-byte-aligned A32 exit address after adr.w + bx r8 (+ optional nop padding).
    let after_bx = ip + 4 + 2;
    let a32_exit = (after_bx + 3) & !3;
    let adr_exit = thumb_imm::assemble(
        THUMB,
        u64::from(ip),
        st,
        thumb_imm::Op::Adr,
        &[Reg(8), varcha_core::Operand::Target(u64::from(a32_exit))],
    )
    .unwrap();
    let (n, st2) = emit_thumb(&mut code, ip, st, &adr_exit);
    assert_eq!(n, 4);
    ip += n as u32;
    st = st2;

    let (bx_exit, st2) = thumb16::Op::Bx
        .assemble(THUMB, u64::from(ip), Condition32::Al, st, &[Reg(8)])
        .unwrap();
    assert_ne!(bx_exit.modifiers & INTERWORK, 0);
    let (n, st3) = emit_thumb(&mut code, ip, st, &bx_exit);
    assert_eq!((n, st2), (2, st3));
    ip += n as u32;
    st = st3;

    if ip < a32_exit {
        let (nop, _) = thumb16::Op::Nop
            .assemble(THUMB, u64::from(ip), Condition32::Al, st, &[])
            .unwrap();
        let (n, _) = emit_thumb(&mut code, ip, st, &nop);
        assert_eq!(n, 2);
        ip += n as u32;
    }
    assert_eq!(ip, a32_exit);

    // --- Section 3: A32 verify r4==17, r5==8, r7==37, r3==0x1245; exit 42 if all pass ---
    emit_a32(&mut code, ip, mov_imm(0, 0), Condition32::Al);
    ip += 4;
    for (reg, expected, bit) in [(4, 17u32, 1u32), (5, 8, 2), (7, 37, 4)] {
        emit_a32(
            &mut code,
            ip,
            bin_imm(A32Op::Cmp, true, None, reg, expected),
            Condition32::Al,
        );
        ip += 4;
        emit_a32(
            &mut code,
            ip,
            bin_imm(A32Op::Orr, false, Some(0), 0, bit),
            Condition32::Ne,
        );
        ip += 4;
    }
    // Build 0x1245 in r2 via mov r2, #0x1200; add r2, r2, #0x45
    emit_a32(&mut code, ip, mov_imm(2, 0x1200), Condition32::Al);
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Add, false, Some(2), 2, 0x45),
        Condition32::Al,
    );
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        A32Data {
            op: A32Op::Cmp,
            set_flags: true,
            rd: None,
            rn: Some(3),
            rhs: A32Rhs::Reg(2),
        },
        Condition32::Al,
    );
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Orr, false, Some(0), 0, 8),
        Condition32::Ne,
    );
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Cmp, true, None, 0, 0),
        Condition32::Al,
    );
    ip += 4;
    emit_a32(
        &mut code,
        ip,
        bin_imm(A32Op::Add, false, Some(0), 0, 42),
        Condition32::Eq,
    );
    ip += 4;
    // Linux ARM EABI exit(r0): mov r7, #1; svc #0
    emit_a32(&mut code, ip, mov_imm(7, 1), Condition32::Al);
    ip += 4;
    let svc = emit_a32_raw_checked(&mut code, ip, 0xef00_0000);
    assert_eq!(svc.mnemonic, "svc");

    let elf = build_elf(&code);
    let path = std::env::temp_dir().join(format!("varcha_qemu_arm32_{}.elf", std::process::id()));
    std::fs::write(&path, &elf).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let output = Command::new("/usr/bin/qemu-arm").arg(&path).output();
    let _ = std::fs::remove_file(&path);
    let output = output.expect("failed to launch /usr/bin/qemu-arm");
    assert_eq!(
        output.status.code(),
        Some(42),
        "qemu-arm exit code mismatch: {:?}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
