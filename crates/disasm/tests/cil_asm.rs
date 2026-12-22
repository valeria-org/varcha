#![cfg(all(feature = "cil", feature = "asm"))]
use varcha::{
    BranchPolicy, Checkpoint, CompactStream, Decoder, Error, Mapping, Options, Statement, Symbol,
    Syntax, Target, assemble_with, checkpoint_at, cil, cil_effects, visit_records, visit_summaries,
};

#[test]
fn cil_assembler_fixed_storage_and_branch_widening() {
    let mut slots = [Statement::Data(&[]); 160];
    let mut a = cil::Assembler::with_storage(cil::DEFAULT, &mut slots).unwrap();
    let skip = a.label().unwrap();
    let done = a.label().unwrap();
    a.ldarg(0).unwrap();
    a.brfalse(skip).unwrap();
    a.ldc_i4(42).unwrap();
    a.br(done).unwrap();
    a.bind(skip).unwrap();
    for _ in 0..135 {
        a.nop().unwrap();
    }
    a.ldc_i4(7).unwrap();
    a.bind(done).unwrap();
    a.ret().unwrap();

    let mut map = [Mapping::default(); 160];
    let mut out = [0u8; 256];
    let len = a
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    let code = &out[..len];
    assert_eq!(code[0], 0x02); // ldarg.0
    assert_eq!(code[1], 0x2c); // brfalse.s stays short (target at IP 10)
    assert_eq!(code[3], 0x1f); // ldc.i4.s 42
    assert_eq!(code[4], 42);
    assert_eq!(code[5], 0x38); // br widened across 135 nops
    assert_eq!(code[len - 2], 0x1d); // ldc.i4.7
    assert_eq!(code[len - 1], 0x2a); // ret

    let mut stream = Decoder::new(cil::DEFAULT, code).unwrap();
    let mut count = 0;
    for item in &mut stream {
        let i = item.unwrap();
        count += 1;
        if i.ip == 5 {
            assert_eq!(i.code, 0x38);
        }
    }
    assert_eq!(count, 141);

    // Force brfalse itself to widen across > 127 bytes.
    let mut b = cil::Assembler::with_storage(cil::DEFAULT, &mut slots).unwrap();
    let end = b.label().unwrap();
    b.ldarg(0).unwrap();
    b.brfalse(end).unwrap();
    for _ in 0..130 {
        b.nop().unwrap();
    }
    b.bind(end).unwrap();
    b.ret().unwrap();
    let len2 = b
        .assemble_into(0, &mut map, &mut out, Options::default())
        .unwrap();
    assert_eq!(out[1], 0x39); // widened brfalse
    assert_eq!(len2, 1 + 5 + 130 + 1);
}

#[cfg(feature = "alloc")]
#[test]
fn cil_assembler_owned_backward_loop_prefixes_mono_and_errors() {
    let mut a = cil::Assembler::new(cil::DEFAULT).unwrap();
    let loop_top = a.label().unwrap();
    let external = a.label().unwrap();
    let mut pre_buf = [0u8; 16];
    a.bind(loop_top).unwrap();
    a.ldloc(0).unwrap();
    a.ldc_i4(1).unwrap();
    a.add().unwrap();
    a.stloc(0).unwrap();
    a.ldloc(0).unwrap();
    a.ldc_i4(10).unwrap();
    a.blt(loop_top).unwrap();
    let call_i = cil::asm::token(cil::DEFAULT, cil::asm::Reference::Callvirt, 0x0a00_0001).unwrap();
    a.prefixed(
        call_i,
        &[cil::asm::Prefix::Constrained(0x0200_0001)],
        &mut pre_buf,
    )
    .unwrap();
    a.br(external).unwrap();
    a.ret().unwrap();

    let assembled = a
        .assemble_with(
            0x100,
            Options {
                branches: BranchPolicy::Widen,
                symbols: &[Symbol {
                    label: external,
                    address: 0x200,
                }],
            },
        )
        .unwrap();
    assert_eq!(assembled.bytes[0], 0x06); // ldloc.0
    assert!(assembled.bytes.ends_with(&[0x2a])); // ret

    // Errors carry exact statement index.
    let mut bad = cil::Assembler::new(cil::DEFAULT).unwrap();
    bad.nop().unwrap();
    let err = bad.ldstr(0x0600_0001).unwrap_err();
    assert_eq!((err.statement, err.reason), (1, Error::Invalid));
    let wrong_prof = cil::asm::simple(cil::MONO, cil::asm::Simple::Nop).unwrap();
    let err = bad.exact(&wrong_prof).unwrap_err();
    assert_eq!((err.statement, err.reason), (1, Error::Profile));

    // Mono private op via mono() helper.
    let mut mono = cil::Assembler::new(cil::MONO_RUNTIME).unwrap();
    mono.mono(cil::mono::Operation::Objaddr, cil::mono::Argument::None)
        .unwrap();
    mono.ret().unwrap();
    let built = mono.assemble(0).unwrap();
    assert_eq!(built.bytes, vec![0xf0, 0x01, 0x2a]);

    // Fixed block assembly matches exact/reference detachment with a switch.
    let mut sw_buf = [0u8; 8];
    let sw = cil::asm::switch(cil::DEFAULT, 0, &[13, 13], &mut sw_buf).unwrap();
    let mut b = cil::Assembler::new(cil::DEFAULT).unwrap();
    b.exact(&sw).unwrap();
    b.ret().unwrap();
    let out = assemble_with(
        &[b.block(0)],
        &mut [Mapping::default(); 2],
        &mut [0u8; 16],
        Options::default(),
    )
    .unwrap();
    assert_eq!(out, 14);
}

#[test]
fn cil_compact_record_stream_display_and_seek() {
    // ldarg.0; constrained. TypeDef 1; callvirt MethodDef 2; br.s +0; ret
    let bytes = [
        0x02, 0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0x6f, 0x02, 0x00, 0x00, 0x06, 0x2b, 0x00, 0x2a,
    ];
    let decoder = cil::CompactDecoder::new(cil::DEFAULT).unwrap();
    let mut stream = CompactStream::with_ip(&decoder, &bytes, 0x10);
    let mut records = [None; 4];
    let mut count = 0;
    while let Some(rec) = stream.try_record().unwrap() {
        records[count] = Some(rec);
        count += 1;
    }
    assert_eq!(count, 4);
    assert_eq!(stream.checkpoint().position, bytes.len());
    assert_eq!(stream.checkpoint().ip, 0x10 + bytes.len() as u64);

    let call = records[1].unwrap();
    assert_eq!(call.code(), 0x6f);
    assert_eq!(call.opcode_offset(), 6);
    assert_eq!(call.len(), 11);
    #[cfg(feature = "info")]
    {
        let eff = cil_effects(&call);
        let (full, _) =
            cil::decode(cil::DEFAULT, &bytes[1..], 0x11, Default::default(), true).unwrap();
        assert_eq!(eff.reads, 3);
        assert_eq!(eff, full.effects);
    }
    #[cfg(feature = "format")]
    {
        let mut buf = [0u8; 64];
        let mut sink = varcha::Buffer::new(&mut buf);
        core::fmt::Write::write_fmt(&mut sink, format_args!("{}", varcha::CilInstText(&call)))
            .unwrap();
        assert_eq!(
            sink.finish().unwrap(),
            "constrained. 0x02000001 callvirt 0x06000002"
        );
        let (full, _) =
            cil::decode(cil::DEFAULT, &bytes[1..], 0x11, Default::default(), true).unwrap();
        let mut expected = [0u8; 64];
        assert_eq!(
            varcha::format_into(&full, Syntax::Default, &mut expected).unwrap(),
            "constrained. 0x02000001 callvirt 0x06000002"
        );
    }

    // visit_records, visit_summaries and checkpoint_at agree.
    let mut at = Checkpoint {
        position: 0,
        ip: 0x10,
        ..Default::default()
    };
    let mut seen = 0;
    let visited = visit_records(&decoder, &bytes, &mut at, true, usize::MAX, |_, _| {
        seen += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!((visited, seen, at.position), (4, 4, bytes.len()));

    let mut sat = Checkpoint {
        position: 0,
        ip: 0x10,
        ..Default::default()
    };
    let mut scount = 0;
    visit_summaries(cil::DEFAULT, &bytes, &mut sat, true, usize::MAX, |_| {
        scount += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!((scount, sat.position), (4, bytes.len()));

    assert_eq!(
        checkpoint_at(cil::DEFAULT, &bytes, 0x10, 12, true)
            .unwrap()
            .ip,
        0x1c
    );
    assert_eq!(
        checkpoint_at(cil::DEFAULT, &bytes, 0x10, 3, true)
            .unwrap_err()
            .error,
        Error::Alignment
    );
    assert_eq!(Target::Cil as u16, 9);
}
