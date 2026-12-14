#![cfg(feature = "encode")]
use varcha_core::Error;
#[cfg(feature = "relocate")]
use varcha_core::State;
use varcha_wasm::{module::*, *};
const SAMPLE: &[u8] = &[
    0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 3, 2, 0, 0, 10, 7, 2, 2, 0, 11, 2, 0, 11, 0,
    3, 1, 120, 255,
];
#[test]
fn nested_sizes_and_opaque_sections() {
    let m = Module::parse(SAMPLE, MVP).unwrap();
    assert_eq!(m.count(), 2);
    m.check_body(0, &mut []).unwrap();
    let mut expr = [1; 128];
    expr[127] = 11;
    let mut output = [0xab; 200];
    let n = SAMPLE.len() + 127 + 2;
    assert_eq!(
        m.replace_expression(0, &expr, &mut [], &mut output[..n - 1]),
        Err(Error::Capacity(n))
    );
    assert_eq!(output, [0xab; 200]);
    assert_eq!(m.replace_expression(0, &expr, &mut [], &mut output), Ok(n));
    let new = Module::parse(&output[..n], MVP).unwrap();
    assert_eq!(new.body(0).unwrap().expression, expr);
    assert_eq!(new.body(1).unwrap().bytes, m.body(1).unwrap().bytes);
    assert_eq!(
        new.sections().last().unwrap().bytes,
        m.sections().last().unwrap().bytes
    );
    assert_eq!(&output[19..26], &[10, 135, 1, 2, 129, 1, 0]);
}
#[test]
fn validation() {
    let m = Module::parse(SAMPLE, MVP).unwrap();
    assert_eq!(
        m.replace_expression(1, &[3, 64, 11], &mut [Frame::Block], &mut []),
        Err(Error::Truncated)
    );
    assert_eq!(
        m.replace_expression(1, &[12, 1, 11], &mut [], &mut []),
        Err(Error::Range)
    );
    assert_eq!(
        m.replace_expression(1, &[11, 11], &mut [], &mut []),
        Err(Error::Context)
    );
    assert!(Module::parse(&SAMPLE[..27], MVP).is_err());
}
#[cfg(feature = "relocate")]
#[test]
fn spaces() {
    let mut i = decode(DEFAULT, &[0x11, 0, 1], 0, State::default(), true)
        .unwrap()
        .0;
    let original = i;
    assert_eq!(
        remap(&mut i, |space, _| if space == Space::Type {
            Ok(158)
        } else {
            Err(Error::Unbound)
        }),
        Err(Error::Unbound)
    );
    assert_eq!(i, original);
    remap(&mut i, |space, _| match space {
        Space::Type => Ok(158),
        Space::Table => Ok(3),
        _ => unreachable!(),
    })
    .unwrap();
    let mut buf = [0; 4];
    encode(&i, 0, &mut buf).unwrap();
    assert_eq!(buf, [0x11, 158, 1, 3]);
}
#[test]
#[ignore = "optional Node.js WebAssembly.validate check"]
fn independent_validator() {
    let mut e = [1; 128];
    e[127] = 11;
    let mut bytes = [0; 200];
    let n = Module::parse(SAMPLE, MVP)
        .unwrap()
        .replace_expression(0, &e, &mut [], &mut bytes)
        .unwrap();
    let script = format!(
        "if(!WebAssembly.validate(new Uint8Array({:?})))process.exit(1)",
        &bytes[..n]
    );
    assert!(
        std::process::Command::new("node")
            .args(["-e", &script])
            .status()
            .unwrap()
            .success()
    )
}
