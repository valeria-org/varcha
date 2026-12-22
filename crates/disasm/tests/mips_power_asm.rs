#![cfg(all(feature = "asm", any(feature = "mips", feature = "power")))]

#[cfg(feature = "mips")]
#[test]
fn mips_assembler_standard_r6_and_mips16() {
    use varcha::{Mapping, MipsAssembler, Operand, State, Statement, mips, step};

    // Standard MIPS32 with delay-slot group + label target.
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = MipsAssembler::with_storage(mips::MIPS32, &mut slots).unwrap();
    let done = a.label().unwrap();
    a.beq(1, 2, done).unwrap();
    let (_, slot_state) = step(mips::MIPS32, &[0, 0, 0, 0x10], 0, State::default(), true).unwrap();
    let (slot_nop, _) = step(mips::MIPS32, &[0, 0, 0, 0], 4, slot_state, true).unwrap();
    a.exact(&slot_nop).unwrap();
    a.addiu(4, 0, 7).unwrap();
    a.bind(done).unwrap();
    a.nop().unwrap();
    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 32];
    let n = a
        .assemble_into(0x1000, &mut map, &mut out, varcha::Options::default())
        .unwrap();
    assert_eq!(n, 16);
    assert_eq!(map[0].group_len, 2);
    let (br, _) = step(mips::MIPS32, &out[..4], 0x1000, State::default(), true).unwrap();
    assert_eq!(br.operands[2], Operand::Target(0x100c));
    let (addiu, _) = step(mips::MIPS32, &out[8..12], 0x1008, State::default(), true).unwrap();
    assert_eq!(addiu.mnemonic, "addiu");

    // MIPS32 R6 compact branch via bc (no delay slot).
    let r6 = mips::MIPS32.with_options(mips::R6);
    let mut r6_slots = [Statement::Data(&[]); 4];
    let mut ar = mips::Assembler::with_storage(r6, &mut r6_slots).unwrap();
    let end = ar.label().unwrap();
    ar.bc(end).unwrap();
    ar.nop().unwrap();
    ar.bind(end).unwrap();
    ar.nop().unwrap();
    let rn = ar
        .assemble_into(0x2000, &mut map, &mut out, varcha::Options::default())
        .unwrap();
    assert_eq!(rn, 12);
    let (bc, _) = step(r6, &out[..4], 0x2000, State::default(), true).unwrap();
    assert_eq!(bc.operands[0], Operand::Target(0x2008));

    // Wrong target rejected.
    let mut bad_slots = [Statement::Data(&[]); 1];
    assert!(matches!(
        MipsAssembler::with_storage(
            varcha::Profile::new(varcha::Target::X86, 64),
            &mut bad_slots
        ),
        Err(varcha::Error::Profile)
    ));
    println!(
        "sizes: NativeView={} Option<NativeView>={} NativeRecord={}",
        size_of::<varcha::NativeView<'_>>(),
        size_of::<Option<varcha::NativeView<'_>>>(),
        size_of::<varcha::NativeRecord>()
    );
}

#[cfg(feature = "power")]
#[test]
fn power_assembler_classic_and_vle_widen() {
    use varcha::{
        BranchPolicy, Mapping, Operand, Options, PowerAssembler, State, Statement, power, step,
    };

    // Classic PPC64 with conditional branch, addi, and blr.
    let mut slots = [Statement::Data(&[]); 8];
    let mut a = PowerAssembler::with_storage(power::PPC64, &mut slots).unwrap();
    let done = a.label().unwrap();
    a.bc(12, 2, done).unwrap();
    a.addi(3, 4, 5).unwrap();
    a.bind(done).unwrap();
    a.blr().unwrap();
    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 32];
    let n = a
        .assemble_into(0x1000, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(n, 12);
    let (bc, _) = step(power::PPC64, &out[..4], 0x1000, State::default(), true).unwrap();
    assert_eq!(bc.operands[2], Operand::Target(0x1008));
    let (addi, _) = step(power::PPC64, &out[4..8], 0x1004, State::default(), true).unwrap();
    assert_eq!(addi.mnemonic, "addi");
    let (blr, _) = step(power::PPC64, &out[8..12], 0x1008, State::default(), true).unwrap();
    assert_eq!((blr.mnemonic, blr.flow), ("bclr", varcha::Flow::Return));

    // VLE se_b widens to e_b across >254 bytes.
    let vle = power::PPC32.with_options(power::VLE);
    let pad = [0u8; 260];
    let mut vslots = [Statement::Data(&[]); 8];
    let mut av = power::Assembler::with_storage(vle, &mut vslots).unwrap();
    let far = av.label().unwrap();
    av.b(far).unwrap();
    av.data(&pad).unwrap();
    av.bind(far).unwrap();
    av.nop().unwrap();
    let mut vout = [0u8; 280];
    let vn = av
        .assemble_into(
            0x2000,
            &mut map,
            &mut vout,
            Options {
                branches: BranchPolicy::Widen,
                symbols: &[],
            },
        )
        .unwrap();
    assert_eq!(vn, 4 + 260 + 2);
    assert!(map[0].widened);
    let (eb, _) = step(vle, &vout[..4], 0x2000, State::default(), true).unwrap();
    assert_eq!(eb.operands[0], Operand::Target(0x2000 + 4 + 260));
}
