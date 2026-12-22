#![no_std]
#![no_main]
use core::hint::{black_box, spin_loop};
use varcha::*;
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        spin_loop()
    }
}
fn retain(reader: &impl CompactReader, input: &[u8]) {
    if let Ok(Some(snapshot)) = CompactStream::new(reader, input).try_snapshot() {
        let _ = black_box(snapshot.view());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let data = black_box(&[0u8; 32][..]);
    let mut out = [0; 96];
    if let Ok(cpu) = x86::processor(black_box("amd-ryzen-9-3900x"))
        && let Ok(p) = cpu.profile(64)
        && let Ok((i, _)) = step(p, black_box(&[0xf7, 0xf3]), 0, State::default(), true)
    {
        let _ = black_box(x86::diagnostics(&i, Some(3)));
        black_box(x86::flags_for(&i, cpu.flags, None));
        let _ = black_box(x86::usage(&i, |entry| {
            black_box(entry);
        }));
    }
    if let Ok(i) = arm::sme::assemble(
        arm::A64.with_options(arm::SME2),
        0,
        arm::sme::Op::SMSTART,
        &[Operand::Imm(black_box(3))],
    ) && let Some(info) = arm::sme::info(&i)
    {
        let _ = black_box(info.transition(black_box(0)));
        let _ = black_box(encode(&i, 0, &mut out));
    }
    if let Ok((i, _)) = step(
        arm::APPLE_M1_MAX,
        black_box(&[3, 0x10, 0x20, 0]),
        0,
        State::default(),
        true,
    ) {
        black_box(arm::apple::transfer(&i, black_box(0x1000)));
    }
    let mut map = [Mapping::default()];
    let mut statements = [Statement::Data(&[]); 1];
    if let Ok(mut a) = x86::Assembler::with_storage(x86::DEFAULT, &mut statements) {
        if a.add(x86::Register::RAX, black_box(128u32)).is_ok() {
            let _ = black_box(a.assemble_into(0x100, &mut map, &mut out, Options::default()));
        }
    }
    if let Ok(mut a) = arm::Assembler::with_storage(arm::A64, &mut statements)
        && a.add(arm::Gpr::X(0), arm::Gpr::X(1), black_box(4096u32))
            .is_ok()
    {
        let _ = black_box(a.assemble_into(0x100, &mut map, &mut out, Options::default()));
    }
    if let Ok(d) = x86::CompactDecoder::new(x86::DEFAULT) {
        retain(&d, data);
    }
    if let Ok(d) = arm::CompactDecoder::new(arm::A64) {
        retain(&d, data);
    }
    for target in [
        Target::X86,
        Target::Arm,
        Target::Mips,
        Target::Power,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Cil,
        Target::Riscv,
    ] {
        let Ok(profile) = default_profile(black_box(target)) else {
            continue;
        };
        if let Ok(reader) = NativeDecoder::new(profile) {
            let mut slots = [None; 4];
            let mut stream = CompactStream::new(&reader, data);
            let _ = black_box(stream.batch(&mut slots));
            black_box(&slots);
            let mut at = Checkpoint::default();
            let _ = black_box(reader.visit(data, &mut at, true, 4, |entry, view| {
                black_box(view.summary(entry.position));
                black_box(view.snapshot(entry)?);
                Ok(())
            }));
        }
        if let Ok(mut decoder) = Decoder::new(profile, data)
            && let Ok(Some(snapshot)) = decoder.try_snapshot()
        {
            let _ = black_box(snapshot.replay(0, &mut out));
            let _ = black_box(snapshot.view());
        }
        if let Ok((i, _)) = step(profile, data, 0, State::default(), true) {
            let _ = black_box(format_into(&i, Syntax::Default, &mut out));
            let mut sink = Buffer::new(&mut out);
            let _ = black_box(render(
                &i,
                &mut printing::Printer::new(
                    &mut sink,
                    printing::Options::default(),
                    Some(&mut |reference| {
                        black_box(reference);
                        Some(printing::Symbol::new("entry"))
                    }),
                    Some(&mut |part| {
                        black_box(part);
                    }),
                ),
            ));
            let _ = black_box(sink.finish());
            let _ = black_box(encode(&i, 0, &mut out));
            let _ = black_box(assemble(
                &[Block {
                    base: 0x100,
                    statements: &[Statement::Instruction(i)],
                }],
                &mut map,
                &mut out,
            ));
        }
    }
    loop {
        spin_loop()
    }
}
