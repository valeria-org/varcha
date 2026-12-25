//! Generic tests covering `varcha_core` traits, `NativeRecord::operands_ref`,
//! `InstText`, and all ten root `<Target>Assembler` aliases.
#![cfg(all(feature = "targets", feature = "format", feature = "asm"))]
use varcha::*;

fn check_backend<B: CompactBackend>(profile: Profile, bytes: &[u8])
where
    B::Record: EncodeRecord,
{
    let decoder = B::new(profile).unwrap();
    assert!(core::mem::size_of::<B>() <= 40);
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
    assert_eq!(record.advance(), view.advance());
    assert_eq!(record.opcode_offset(), view.opcode_offset());
    let _ = state;

    let full = record.to_instruction(profile, &bytes[..len]);
    assert_eq!(view.operands(), full.operands);
    assert_eq!(view.operand(0), view.operands()[0]);
    assert!(view.operand_count() <= 5);
    let repacked = B::Record::from_instruction(&full).unwrap();
    assert_eq!(repacked.code(), record.code());
    assert_eq!(record.effects(profile).unwrap(), full.effects);

    let text = alloc::format!("{}", InstText::new(&record, profile));
    let mut direct = alloc::string::String::new();
    record
        .format_record(profile, &bytes[..len], Syntax::Default, &mut direct)
        .unwrap();
    assert_eq!(text, direct);
    let view_text = alloc::format!("{}", ViewText::new(&view));
    let mut expanded_text = alloc::string::String::new();
    format(&view.expand(), Syntax::Default, &mut expanded_text).unwrap();
    assert_eq!(view_text, expanded_text);
    let native_dec = NativeDecoder::new(profile).unwrap();
    let mut nv_at = Checkpoint {
        ip: 0x1000,
        ..Default::default()
    };
    let mut nv_text = alloc::string::String::new();
    let mut nv_into = alloc::string::String::new();
    native_dec
        .visit(&bytes[..len], &mut nv_at, true, 1, |_, nv| {
            assert_eq!(nv.advance(), view.advance());
            assert_eq!(nv.opcode_offset(), view.opcode_offset());
            assert_eq!(nv.operand_count(), view.operand_count());
            assert_eq!(nv.operand(0), view.operand(0));
            let nr = nv.try_record().unwrap();
            assert_eq!(nr.code(), record.code());
            assert_eq!(nr.advance(), record.advance());
            assert_eq!(nr.opcode_offset(), record.opcode_offset());
            nv_text = alloc::format!("{}", NativeViewText(&nv, Syntax::Default));
            let mut buf = [0u8; 128];
            nv_into =
                alloc::string::String::from(nv.format_into(Syntax::Default, &mut buf).unwrap());
            #[cfg(feature = "alloc")]
            assert_eq!(nv.format(Syntax::Default).unwrap(), nv_into);
            Ok(())
        })
        .unwrap();
    assert_eq!(nv_text, expanded_text);
    assert_eq!(nv_into, expanded_text);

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

#[test]
fn x86_checked_and_bits_round_trip() {
    let bytes = [0x48, 0x01, 0xd8];
    let (mut inst, _) = x86::decode(x86::DEFAULT, &bytes, 0x1000, State::default(), true).unwrap();
    let checked = x86::checked(&inst).unwrap();
    assert_eq!(checked.code, inst.code);
    assert_eq!(checked.ip, 0x1000);
    inst.available = false;
    assert_eq!(x86::checked(&inst), Err(Error::Profile));

    let dec = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let rec = dec.decode_inst(&bytes, 0x1000, true).unwrap();
    let words = rec.to_bits();
    assert_eq!(x86::Inst::from_bits(words), Some(rec));
    let mut bad = words;
    bad[5] |= 3u64 << (32 + 29);
    assert_eq!(x86::Inst::from_bits(bad), None);
}

#[test]
fn inherent_compact_view_parity_and_lua_decoder_size() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<lua::CompactDecoder>();
    assert!(core::mem::size_of::<lua::CompactDecoder>() <= 8);

    macro_rules! check_inherent {
        ($dec:expr, $bytes:expr) => {{
            let (view, _) = $dec.read($bytes, 0x1000, State::default(), true).unwrap();
            assert_eq!(view.advance(), view.len() as u64);
            let _ = view.opcode_offset();
            let mut a = alloc::string::String::new();
            let mut b = alloc::string::String::new();
            view.format(Syntax::Default, &mut a).unwrap();
            format(&view.expand(), Syntax::Default, &mut b).unwrap();
            assert_eq!(a, b);
        }};
    }

    let x86_dec = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    check_inherent!(x86_dec, &[0x90]);
    let arm_dec = arm::CompactDecoder::new(arm::A64).unwrap();
    check_inherent!(arm_dec, &[0x1f, 0x20, 0x03, 0xd5]);
    let mips_dec = mips::CompactDecoder::new(mips::MIPS32).unwrap();
    check_inherent!(mips_dec, &[0x00, 0x00, 0x00, 0x00]);
    let power_dec = power::CompactDecoder::new(power::PPC64).unwrap();
    check_inherent!(power_dec, &[0x60, 0x00, 0x00, 0x00]);
    let cil_dec = cil::CompactDecoder::new(cil::DEFAULT).unwrap();
    check_inherent!(cil_dec, &[0x00]);
    let evm_dec = evm::CompactDecoder::new(evm::DEFAULT).unwrap();
    check_inherent!(evm_dec, &[0x00]);
    let lua_dec = lua::CompactDecoder::new(lua::DEFAULT).unwrap();
    check_inherent!(lua_dec, &[0x00, 0x00, 0x00, 0x00]);
    let py_dec = cpython::CompactDecoder::new(cpython::PY311).unwrap();
    check_inherent!(py_dec, &[9, 0]);
    let wasm_dec = wasm::CompactDecoder::new(wasm::DEFAULT).unwrap();
    check_inherent!(wasm_dec, &[0x01]);
    let rv_dec = riscv::CompactDecoder::new(riscv::RV64).unwrap();
    check_inherent!(rv_dec, &[0x13, 0x00, 0x00, 0x00]);
}

#[test]
fn truncated_evm_advance_prefix_offsets_and_long_native_view_format() {
    // Truncated EVM PUSH4: 2 bytes available, logical advance 5.
    let evm_bytes = [0x63u8, 0xaa];
    let evm_dec = evm::CompactDecoder::new(evm::DEFAULT).unwrap();
    let (evm_view, _) = evm_dec
        .read_view(&evm_bytes, 0x100, State::default(), true)
        .unwrap();
    let evm_rec = evm_view.try_record().unwrap();
    assert_eq!((evm_view.len(), evm_view.advance()), (2, 5));
    assert_eq!(
        (PackedRecord::len(&evm_rec), PackedRecord::advance(&evm_rec)),
        (2, 5)
    );
    let evm_native = NativeDecoder::new(evm::DEFAULT).unwrap();
    let mut at = Checkpoint {
        ip: 0x100,
        ..Default::default()
    };
    evm_native
        .visit(&evm_bytes, &mut at, true, 1, |_, nv| {
            assert_eq!((nv.len(), nv.advance()), (2, 5));
            let nr = nv.try_record().unwrap();
            assert_eq!((nr.len(), nr.advance()), (2, 5));
            Ok(())
        })
        .unwrap();

    // Prefixed x86, CIL, and CPython instructions preserve opcode_offset() > 0.
    let prefixed: &[(Profile, &[u8])] = &[
        (x86::DEFAULT, &[0xf0, 0x48, 0x01, 0xd8]),
        (
            cil::DEFAULT,
            &[0xfe, 0x16, 1, 0, 0, 0x1b, 0x6f, 1, 0, 0, 0x0a],
        ),
        (cpython::PY311, &[144, 1, 100, 2]),
    ];
    for &(profile, raw) in prefixed {
        let (full, _) = step(profile, raw, 0x1000, State::default(), true).unwrap();
        assert!(full.opcode_offset > 0, "{profile:?} {raw:02x?}");
        let nd = NativeDecoder::new(profile).unwrap();
        let mut at = Checkpoint {
            ip: 0x1000,
            ..Default::default()
        };
        nd.visit(raw, &mut at, true, 1, |_, nv| {
            assert_eq!(nv.opcode_offset(), full.opcode_offset);
            let nr = nv.try_record().unwrap();
            assert_eq!(nr.opcode_offset(), full.opcode_offset);
            Ok(())
        })
        .unwrap();
    }

    // Long (>128 B) WebAssembly br_table formats identically without expand().
    let mut br = alloc::vec![0x0eu8, 60];
    br.extend(core::iter::repeat_n(0u8, 61));
    let wasm_native = NativeDecoder::new(wasm::DEFAULT).unwrap();
    let mut at = Checkpoint::default();
    wasm_native
        .visit(&br, &mut at, true, 1, |_, nv| {
            let mut ref_text = alloc::string::String::new();
            format(&nv.expand(), Syntax::Default, &mut ref_text).unwrap();
            assert!(ref_text.len() > 128, "len={}", ref_text.len());
            let mut direct = alloc::string::String::new();
            nv.format_to(Syntax::Default, &mut direct).unwrap();
            assert_eq!(direct, ref_text);
            assert_eq!(
                alloc::format!("{}", NativeViewText(&nv, Syntax::Default)),
                ref_text
            );
            #[cfg(feature = "alloc")]
            assert_eq!(nv.format(Syntax::Default).unwrap(), ref_text);
            Ok(())
        })
        .unwrap();
}
