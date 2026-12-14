#![cfg(feature = "encode")]
//! Optional, read-only differential check. No fixture checkout needed to build.
use varcha_cil::*;
use varcha_core::*;
fn read<const N: usize>(data: &mut &[u8]) -> [u8; N] {
    let (front, tail) = data.split_at(N);
    *data = tail;
    front.try_into().unwrap()
}
fn word(data: &mut &[u8]) -> u32 {
    u32::from_le_bytes(read(data))
}
#[test]
#[ignore = "Set CIL_CORPUS to the directory of PEReader fixtures"]
fn pe_reader() {
    let root = std::path::PathBuf::from(std::env::var_os("CIL_CORPUS").unwrap());
    let mut totals = (0, 0, 0);
    for line in std::fs::read_to_string(root.join("reflection-opcodes.tsv"))
        .unwrap()
        .lines()
    {
        let mut columns = line.split('\t');
        let key = u32::from_str_radix(columns.next().unwrap(), 16).unwrap();
        if !(0xf8..=0xff).contains(&key) {
            assert_eq!(name(key), columns.next(), "{key:x}")
        }
    }
    for dir in ["", "framework2", "framework4", "net5", "net8", "net9"] {
        let file = std::fs::read(root.join(dir).join("runtime-corpus.bin")).unwrap();
        let mut data = file.as_slice();
        assert_eq!(&read::<4>(&mut data), b"FNET");
        while !data.is_empty() {
            let id = word(&mut data);
            let length = word(&mut data) as usize;
            let (method, records) = data.split_at(length);
            // These fixtures supply PEReader's code slice, not the original
            // header or clauses. Wrap it in a fat header, check grouped
            // boundaries and move every instruction forward by one NOP.
            check_body(id, method);
            data = records;
            let mut pos = 0;
            for _ in 0..word(&mut data) {
                let ip = word(&mut data) as u64;
                let n = word(&mut data) as usize;
                let code = u16::from_le_bytes(read(&mut data)) as u32;
                let expected = u64::from_le_bytes(read(&mut data));
                let (i, _) = decode(
                    DEFAULT.with_options(RAW_PREFIXES),
                    &method[pos..],
                    ip,
                    State::default(),
                    true,
                )
                .unwrap();
                assert_eq!(
                    (pos as u64, i.bytes.len(), i.code),
                    (ip, n, code),
                    "method {id}"
                );
                let actual = match i.operands[0] {
                    Operand::None => 0,
                    Operand::Index(v) => v as u64,
                    Operand::Imm(v) | Operand::Target(v) => v,
                    Operand::Signed(v) => v as u64,
                    Operand::Bytes(_) => {
                        totals.2 += 1;
                        let targets = switch_targets(&i).unwrap();
                        let num = targets.len();
                        for t in targets {
                            assert_eq!(t, word(&mut data) as u64)
                        }
                        num as u64
                    }
                    _ => panic!(),
                };
                assert_eq!(actual, expected, "method {id} ip {ip}");
                let mut out = vec![0; n];
                assert_eq!(encode(&i, ip, &mut out), Ok(n));
                assert_eq!(out, i.bytes);
                pos += n;
                totals.1 += 1;
            }
            assert_eq!(pos, method.len());
            totals.0 += 1;
        }
    }
    assert_eq!(totals, (3056, 66130, 40));
    println!("{totals:?}");
}

fn check_body(id: u32, code: &[u8]) {
    use method::{BranchHandling, MethodBody, Offset};
    let p = DEFAULT.with_options(STATIC_VIRTUAL);
    let mut wrapped = vec![3, 0x30, 8, 0];
    wrapped.extend((code.len() as u32).to_le_bytes());
    wrapped.extend([0; 4]);
    wrapped.extend(code);
    let body = MethodBody::parse(&wrapped).unwrap();
    let mode = BranchHandling::Remap;
    let mut scratch = vec![0; body.replacement_scratch(code.len() + 1, mode).unwrap()];
    body.validate(p, &mut scratch)
        .unwrap_or_else(|e| panic!("method {id}: {e:?}"));
    body.visit_tokens(p, |_| Ok(()))
        .unwrap_or_else(|e| panic!("method {id}, token: {e:?}"));
    let mut offsets = Vec::new();
    let mut n = 0;
    while n < code.len() {
        offsets.push(Offset {
            old: n as u32,
            new: n as u32 + 1,
        });
        n += decode(p, &code[n..], n as u64, State::default(), true)
            .unwrap()
            .0
            .bytes
            .len();
    }
    let mut replacement = vec![0];
    replacement.extend(code);
    let mut out = vec![0; wrapped.len() + 1];
    assert_eq!(
        body.replace_checked(p, &replacement, &offsets, mode, &mut scratch, &mut out),
        Ok(out.len())
    );
    assert_eq!(MethodBody::parse(&out).unwrap().code(), replacement);
}
