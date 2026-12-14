#![cfg(all(feature = "format", feature = "x86"))]

use varcha::printing::{Options, Printer, Radix, Reference, ReferenceKind, Role, Symbol};
use varcha::*;

#[test]
fn single_pass_utf8_and_exact_boundaries() {
    let i = Decoder::with_ip(x86::DEFAULT, &[0x48, 0x8b, 5, 0x2d, 0x12, 0, 0], 4096)
        .unwrap()
        .try_decode()
        .unwrap()
        .unwrap();
    let mut buf = [0; 64];
    let mut writer = Buffer::new(&mut buf);
    let mut count = 0;
    let mut spans = Vec::new();
    let mut resolve = |r: Reference| {
        count += 1;
        assert_eq!(
            (r.kind, r.operand, r.address, r.element),
            (ReferenceKind::Memory, 1, 8756, None)
        );
        Some(Symbol {
            name: "πVar",
            addend: -12,
        })
    };
    let options = Options {
        syntax: Syntax::Gas,
        radix: Radix::Hex,
        uppercase_registers: true,
        uppercase_mnemonics: true,
        ..Options::default()
    };
    render(
        &i,
        &mut Printer::new(
            &mut writer,
            options,
            Some(&mut resolve),
            Some(&mut |p| spans.push(p)),
        ),
    )
    .unwrap();
    assert_eq!(count, 1);
    let text = writer.finish().unwrap();
    assert_eq!(text, "MOVQ πVar-0xc(%RIP), %RAX");
    let mut pos = 0;
    for s in spans {
        assert_eq!(s.offset, pos);
        pos += s.len;
        let part = &text[s.offset..pos];
        if s.role == Role::Register {
            assert_eq!(s.operand, Some(u8::from(part == "%RIP")));
        }
        if s.role == Role::Symbol {
            assert_eq!(part, "πVar");
        }
    }
    assert_eq!(pos, text.len());
}

#[test]
fn branches_resolve_but_equal_immediates_do_not() {
    let mut count = 0;
    let mut text = String::new();
    let mut resolve = |r: Reference| {
        count += 1;
        assert_eq!(r.address, 12);
        Some(Symbol::new("loop"))
    };
    let mut printer = Printer::new(&mut text, Options::default(), Some(&mut resolve), None);
    let d = Decoder::new(x86::DEFAULT, &[0x83, 0xc0, 12, 0xeb, 7]).unwrap();
    for i in d {
        render(&i.unwrap(), &mut printer).unwrap();
    }
    assert_eq!(text, "add eax, 0xcjmp loop");
    assert_eq!(count, 1);
}

#[cfg(all(feature = "alloc", feature = "wip-cil"))]
#[test]
fn repeated_switch_destinations_have_distinct_indexes() {
    let bytes = [0x45, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let i = Decoder::new(cil::DEFAULT, &bytes)
        .unwrap()
        .try_decode()
        .unwrap()
        .unwrap();
    let f = render_owned(&i, Options::default(), |r| {
        assert_eq!(
            (r.kind, r.operand, r.address),
            (ReferenceKind::Switch, 0, 13)
        );
        Some(Symbol::new(if r.element == Some(0) {
            "one"
        } else {
            "two"
        }))
    })
    .unwrap();
    assert_eq!(f.text, "switch (one, two)");
    assert_eq!(f.parts.iter().filter(|p| p.role == Role::Symbol).count(), 2);
}
