//! Generic tests covering `varcha_core` traits, `NativeRecord::operands_ref`,
//! `InstText`, and all ten root `<Target>Assembler` aliases.
#![cfg(all(feature = "targets", feature = "format", feature = "asm"))]
use varcha::*;

fn check_backend<B: CompactBackend>(profile: Profile, bytes: &[u8])
where
    B::Record: EncodeRecord,
{
    let decoder = B::new(profile).unwrap();
    assert_eq!(decoder.profile(), profile);
    let (view, state) = decoder
        .read_view(bytes, 0x1000, State::default(), true)
        .unwrap();
    assert_eq!(view.ip(), 0x1000);
    assert!(!view.bytes().is_empty());
    let summary = decoder
        .scan_summary(bytes, 0x1000, State::default(), 0, true)
        .unwrap()
        .0;
    assert_eq!(summary.len, view.len());
    let (record, len, _adv, _next) = decoder
        .decode_record(bytes, 0x1000, State::default(), true)
        .unwrap();
    assert_eq!(len, view.len());
    assert_eq!(record, view.try_record().unwrap());
    let _ = state;

    let full = record.to_instruction(profile, &bytes[..len]);
    let repacked = B::Record::from_instruction(&full).unwrap();
    assert_eq!(repacked.code(), record.code());
    assert_eq!(record.effects(profile).unwrap(), full.effects);

    let text = alloc::format!("{}", InstText::new(&record, profile));
    let mut direct = alloc::string::String::new();
    record
        .format_record(profile, &bytes[..len], Syntax::Default, &mut direct)
        .unwrap();
    assert_eq!(text, direct);

    let mut enc = [0u8; 33];
    let n = record.encode_record(profile, 0x1000, &mut enc).unwrap();
    assert_eq!(&enc[..n], &bytes[..len]);
}

extern crate alloc;

#[test]
fn all_ten_backends_satisfy_generic_traits() {
    check_backend::<x86::CompactDecoder>(x86::DEFAULT, &[0x90]);
    check_backend::<arm::CompactDecoder>(arm::A64, &[0x1f, 0x20, 0x03, 0xd5]);
    check_backend::<mips::CompactDecoder>(mips::MIPS32, &[0x00, 0x00, 0x00, 0x00]);
    check_backend::<power::CompactDecoder>(power::PPC64, &[0x60, 0x00, 0x00, 0x00]);
    check_backend::<cil::CompactDecoder>(cil::DEFAULT, &[0x00]);
    check_backend::<evm::CompactDecoder>(evm::DEFAULT, &[0x00]);
    check_backend::<lua::CompactDecoder>(lua::DEFAULT, &[0x00, 0x00, 0x00, 0x00]);
    check_backend::<cpython::CompactDecoder>(cpython::PY311, &[9, 0]);
    check_backend::<wasm::CompactDecoder>(wasm::DEFAULT, &[0x01]);
    check_backend::<riscv::CompactDecoder>(riscv::RV64, &[0x13, 0x00, 0x00, 0x00]);
}

#[test]
fn native_record_operands_ref_preserves_wasm_v128_bytes() {
    // v128.const (0xfd 0x0c) followed by 16 payload bytes.
    let mut bytes = [0u8; 18];
    bytes[0] = 0xfd;
    bytes[1] = 0x0c;
    for (idx, slot) in bytes[2..].iter_mut().enumerate() {
        *slot = idx as u8;
    }
    let dec = NativeDecoder::new(wasm::DEFAULT).unwrap();
    let mut at = Checkpoint::default();
    let mut rec = None;
    visit_records(&dec, &bytes, &mut at, true, 1, |_, r| {
        rec = Some(r);
        Ok(())
    })
    .unwrap();
    let rec = rec.unwrap();
    assert_eq!(rec.operands()[0], Operand::None);
    assert_eq!(rec.operands_ref()[0], Operand::Bytes(&bytes[2..]));
}

#[test]
fn root_assembler_aliases_match_backend_modules() {
    fn same<A: 'static, B: 'static>() {
        assert_eq!(core::any::TypeId::of::<A>(), core::any::TypeId::of::<B>());
    }
    same::<X86Assembler<'static, 'static>, x86::Assembler<'static, 'static>>();
    same::<ArmAssembler<'static, 'static>, arm::Assembler<'static, 'static>>();
    same::<MipsAssembler<'static, 'static>, mips::Assembler<'static, 'static>>();
    same::<PowerAssembler<'static, 'static>, power::Assembler<'static, 'static>>();
    same::<CilAssembler<'static, 'static>, cil::Assembler<'static, 'static>>();
    same::<EvmAssembler<'static, 'static>, evm::Assembler<'static, 'static>>();
    same::<LuaAssembler<'static, 'static>, lua::Assembler<'static, 'static>>();
    same::<CPythonAssembler<'static, 'static>, cpython::Assembler<'static, 'static>>();
    same::<WasmAssembler<'static, 'static>, wasm::Assembler<'static, 'static>>();
    same::<RiscvAssembler<'static, 'static>, riscv::Assembler<'static, 'static>>();
}
