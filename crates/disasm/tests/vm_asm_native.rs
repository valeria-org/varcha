#![cfg(all(
    feature = "targets",
    feature = "asm",
    feature = "format",
    feature = "info"
))]
use varcha::*;

#[test]
fn all_eight_targets_work_through_native_decoder_and_record() {
    assert!(size_of::<NativeView<'_>>() <= 48);
    assert!(size_of::<Option<NativeView<'_>>>() <= 48);
    assert!(size_of::<NativeRecord>() <= 56);

    let cases: &[(Profile, &[u8])] = &[
        (x86::DEFAULT, &[0x90, 0xc3]),
        (arm::A64, &[0x1f, 0x20, 0x03, 0xd5]),
        (cil::DEFAULT, &[0x00, 0x2a]),
        (evm::DEFAULT, &[0x60, 0x2a, 0x5b]),
        (lua::DEFAULT, &[0x00, 0x00, 0x00, 0x00]),
        (cpython::PY311, &[9, 0]),
        (wasm::DEFAULT, &[0x01, 0x0b]),
        (riscv::RV64, &[0x13, 0x00, 0x00, 0x00]),
    ];

    for &(profile, bytes) in cases {
        let dec = NativeDecoder::new(profile).unwrap();
        let mut at = Checkpoint::default();
        let mut views = Vec::new();
        dec.visit(bytes, &mut at, true, usize::MAX, |cp, view| {
            assert_eq!(view.profile(), profile);
            assert_eq!(view.summary(cp.position).len, view.len());
            views.push((cp, view));
            Ok(())
        })
        .unwrap();
        assert!(!views.is_empty());

        let mut rat = Checkpoint::default();
        let mut recs = Vec::new();
        visit_records(&dec, bytes, &mut rat, true, usize::MAX, |cp, rec| {
            assert_eq!(rec.ip(), cp.ip);
            let mut text = [0u8; 64];
            let s = rec
                .format_into(profile, &bytes[cp.position..], Syntax::Default, &mut text)
                .unwrap();
            assert!(!s.is_empty());
            assert!(rec.effects(profile).is_ok());
            recs.push(rec);
            Ok(())
        })
        .unwrap();
        assert_eq!(recs.len(), views.len());
        assert_eq!(rat, at);
    }
}

#[test]
fn evm_short_push_record_reader_preserves_advance() {
    let dec = evm::CompactDecoder::new(evm::DEFAULT).unwrap();
    let mut stream = CompactStream::with_ip(&dec, &[0x61, 0xab], 0x10);
    let rec = stream.try_record().unwrap().unwrap();
    assert_eq!(rec.len(), 2);
    assert_eq!(rec.advance(), 3);
    assert_eq!(stream.position(), 2);
    assert_eq!(stream.ip(), 0x13);
}

#[test]
fn vm_block_assemblers_smoke() {
    let mut map = [Mapping::default(); 8];
    let mut out = [0u8; 64];

    // EVM assembler
    let mut evm_slots = [Statement::Data(&[]); 8];
    let mut ea = evm::Assembler::with_storage(evm::DEFAULT, &mut evm_slots).unwrap();
    let dest = ea.label().unwrap();
    ea.jump_address(dest).unwrap();
    ea.jump().unwrap();
    ea.bind(dest).unwrap();
    ea.jumpdest().unwrap();
    ea.stop().unwrap();
    let n = ea
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(&out[..n], &[0x60, 0x03, 0x56, 0x5b, 0x00]);

    // Lua assembler
    let mut lua_slots = [Statement::Data(&[]); 8];
    let mut la = lua::Assembler::with_storage(lua::DEFAULT, &mut lua_slots).unwrap();
    let ltarget = la.label().unwrap();
    la.jump(ltarget).unwrap();
    la.select("RETURN0", &[]).unwrap();
    la.bind(ltarget).unwrap();
    la.select("RETURN0", &[]).unwrap();
    let ln = la
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(ln, 12);

    // CPython assembler
    let mut py_slots = [Statement::Data(&[]); 8];
    let mut pa = cpython::Assembler::with_storage(cpython::PY311, &mut py_slots).unwrap();
    let ptarget = pa.label().unwrap();
    pa.jump_forward(ptarget).unwrap();
    pa.op_none(9).unwrap(); // NOP
    pa.bind(ptarget).unwrap();
    pa.op_none(83).unwrap(); // RETURN_VALUE
    let pn = pa
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(&out[..pn], &[110, 1, 9, 0, 83, 0]);

    // Wasm assembler
    let mut wasm_slots = [Statement::Data(&[]); 8];
    let mut wa = wasm::Assembler::with_storage(wasm::DEFAULT, &mut wasm_slots).unwrap();
    wa.local_get(0).unwrap();
    wa.i32_const(7).unwrap();
    wa.i32_add().unwrap();
    wa.end().unwrap();
    let wn = wa
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(&out[..wn], &[0x20, 0x00, 0x41, 0x07, 0x6a, 0x0b]);
}
