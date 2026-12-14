//! Archived reader fragments for the disabled comparison targets.
fn il(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = cil::Decoder::new(b, 0, cil::DecoderOptions::ECMA335);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn m32(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = mips::Decoder::new(b, 0, mips::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn p64(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = power::Decoder::new(64, b, 0, power::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn l51(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = lua::Decoder::new(lua::Version::Lua51, b, 0, lua::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code() as u32)
    }
}
fn legacy_workloads(root:&std::path::Path){
    let rows: [(&str, Profile, Visit, &[u8]); 4] = [
        (
            "fNET",
            varcha::cil::DEFAULT,
            il,
            &[2, 3, 0x58, 0x0a, 6, 0x1f, 4, 0x5a, 0x2a],
        ),
        (
            "fMIPS",
            varcha::mips::DEFAULT,
            m32,
            &[
                0x21, 0x40, 0x09, 0x01, 1, 0, 8, 0x25, 0, 0, 0, 0, 8, 0, 0xe0, 3, 0, 0, 0, 0,
            ],
        ),
        (
            "fPPC",
            varcha::power::DEFAULT,
            p64,
            &[
                0x38, 0x60, 0, 1, 0x38, 0x63, 0, 2, 0x60, 0, 0, 0, 0x4e, 0x80, 0, 0x20,
            ],
        ),
        (
            "fLUA",
            Profile::new(Target::Lua, 51),
            l51,
            &[0, 0, 0x80, 0, 1, 0, 0, 0, 12, 0, 0, 0, 30, 0, 0x80, 0],
        ),
    ];
    let mut methods = Vec::new();
    for dir in ["", "framework2", "framework4", "net5", "net8", "net9"] {
        let corpus = std::fs::read(
            root.join("fNET/tests/data")
                .join(dir)
                .join("runtime-corpus.bin"),
        )
        .unwrap();
        let mut bytes = &corpus[4..];
        while !bytes.is_empty() {
            let size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
            methods.extend_from_slice(&bytes[8..8 + size]);
            bytes = &bytes[8 + size..];
            let records = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            bytes = &bytes[4..];
            for _ in 0..records {
                let extra = if bytes[8..10] == [0x45, 0] {
                    u64::from_le_bytes(bytes[10..18].try_into().unwrap()) as usize * 4
                } else {
                    0
                };
                bytes = &bytes[18 + extra..];
            }
        }
    }
    let raw = varcha::cil::DEFAULT.with_options(varcha::cil::RAW_PREFIXES);
    assert_eq!(varcha::Decoder::new(raw, &methods).unwrap().count(), 66130);
    compare("fNET-methods", raw, il, &methods);
    for (name, p, reference, words, be) in [
        (
            "fARM64-fp",
            varcha::arm::DEFAULT,
            a64 as Visit,
            [0x1e232841u32, 0x1e6638a4, 0x1e691907, 0x1f020c20],
            false,
        ),
        (
            "fMIPS-fp",
            varcha::mips::DEFAULT,
            m32,
            [0x46051840, 0x46262080, 0x46241432, 0x4603083e],
            false,
        ),
        (
            "fPPC-fp",
            varcha::power::DEFAULT,
            p64,
            [0xffe0282a, 0xefc1a82b, 0xffb50829, 0xfd2604b2],
            true,
        ),
    ] {
        let bytes: Vec<_> = words
            .into_iter()
            .flat_map(|w| if be { w.to_be_bytes() } else { w.to_le_bytes() })
            .collect();
        compare(name, p, reference, &bytes.repeat(4096));
    }
}
