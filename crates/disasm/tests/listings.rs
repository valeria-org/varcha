#![cfg(all(feature = "format", feature = "x86"))]
use varcha::*;
#[test]
fn token_offsets_and_symbols() {
    let i = Decoder::new(x86::DEFAULT, &[0xe9, 5, 0, 0, 0])
        .unwrap()
        .try_decode()
        .unwrap()
        .unwrap();
    let mut buf = [0; 80];
    let mut text = String::new();
    for t in tokens(&i, Syntax::Intel, &mut buf).unwrap() {
        assert_eq!(t.offset, text.len());
        text.push_str(t.text)
    }
    assert_eq!(text, InstructionText(&i, Syntax::Intel).to_string());
    let mut annotated = String::new();
    with_symbols(
        &i,
        Syntax::Intel,
        |n, ip| {
            assert_eq!((n, ip), (0, 10));
            Some("done")
        },
        &mut annotated,
    )
    .unwrap();
    assert_eq!(annotated, format!("{text} <done>"))
}
#[test]
#[cfg(all(feature = "alloc", feature = "wip-arm32"))]
fn detached_predicate() {
    let snapshot = {
        let mut bytes = [0x14, 0xbf, 8, 0x46];
        let mut d = Decoder::new(arm::THUMB, &bytes).unwrap();
        d.try_decode().unwrap();
        let snap = d.try_decode().unwrap().unwrap().snapshot();
        bytes.fill(0);
        snap
    };
    let i = snapshot.view().unwrap();
    assert_eq!(i.origin().position, 2);
    assert_ne!(i.origin().state, State::default());
    assert_eq!(i.bytes, [8, 0x46])
}
#[test]
#[cfg(feature = "std")]
fn listing() {
    let mut d = Decoder::new(x86::DEFAULT, &[0x90, 0xc3]).unwrap();
    let mut out = Vec::new();
    write_listing(&mut d, Syntax::Intel, &mut out).unwrap();
    assert_eq!(out, b"0000000000000000  nop\n0000000000000001  ret\n")
}
