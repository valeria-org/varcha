#![cfg(all(feature = "asm", feature = "info"))]
//! Reflection.Emit from the .NET 10.0.13 runtime. Re-run the ignored
//! comparison with a .NET 10 SDK. No compiler is needed for the fixed cases.
use varcha_cil::asm::{self, Constant, Reference, Simple, Variable};
use varcha_cil::{DEFAULT, Signature, encode, method::MethodBody};
use varcha_core::{Error, Instruction};

const ORACLE: &str = "\
sig|0A000001|00010808
sig|0A000002|2002010308
sig|0A000003|200008
body|direct|00010808|1|02280100000A2A
sig|11000001|00010808
body|indirect|00010808|2|02FE060100000A29010000112A
body|constructed|00010808|3|1F6102730200000A6F0300000A2A
body|table|00010808|1|0245020000000200000004000000152A162A172A";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn assemble(name: &str) -> Vec<u8> {
    let mut code = vec![];
    let mut emit = |i: Instruction<'_>| {
        let ip = code.len();
        let n = i.advance as usize;
        assert_eq!(encode(&i, ip as u64, &mut []), Err(Error::Capacity(n)));
        code.resize(ip + n, 0);
        assert_eq!(encode(&i, ip as u64, &mut code[ip..]), Ok(n));
    };
    let slot = asm::variable(DEFAULT, Variable::Ldarg, 0).unwrap();
    let member = |op, n| asm::token(DEFAULT, op, n).unwrap();
    let constant = |n| asm::constant(DEFAULT, Constant::I4(n)).unwrap();
    let ret = asm::simple(DEFAULT, Simple::Ret).unwrap();
    match name {
        "direct" => {
            emit(slot);
            emit(member(Reference::Call, 0x0a000001));
        }
        "indirect" => {
            emit(slot);
            emit(member(Reference::Ldftn, 0x0a000001));
            emit(member(Reference::Calli, 0x11000001));
        }
        "constructed" => {
            emit(constant(97));
            emit(slot);
            emit(member(Reference::Newobj, 0x0a000002));
            emit(member(Reference::Callvirt, 0x0a000003));
        }
        "table" => {
            emit(slot);
            emit(asm::switch(DEFAULT, 1, &[16, 18], &mut [0; 8]).unwrap());
            emit(constant(-1));
            emit(ret);
            emit(constant(0));
            emit(ret);
            emit(constant(1));
        }
        _ => panic!("unexpected case: {name}"),
    }
    emit(ret);
    code
}

fn compare(lines: &str) {
    let mut sigs = std::collections::BTreeMap::new();
    let mut seen = 0;
    for line in lines.lines() {
        let fields: Vec<_> = line.split('|').collect();
        match fields.as_slice() {
            ["sig", id, blob] => {
                let key = u32::from_str_radix(id, 16).unwrap();
                sigs.insert(key, Signature::parse(&hex(blob)).unwrap());
            }
            ["body", name, blob, limit, code] => {
                let sig = Signature::parse(&hex(blob)).unwrap();
                let code = hex(code);
                assert_eq!(assemble(name), code);
                let mut header = vec![3, 0x30];
                header.extend(limit.parse::<u16>().unwrap().to_le_bytes());
                header.extend((code.len() as u32).to_le_bytes());
                header.extend([0; 4]);
                header.extend(code);
                let body = MethodBody::parse(&header).unwrap();
                let mut bytes = vec![0; body.stack_scratch().unwrap()];
                let map = body
                    .analyze_stack(
                        DEFAULT,
                        sig,
                        |t| Ok(sigs.get(&t.value).copied()),
                        &mut bytes,
                    )
                    .unwrap();
                // ILGenerator reports a conservative upper bound for newobj.
                let peak = if matches!(*name, "indirect" | "constructed") {
                    2
                } else {
                    1
                };
                assert_eq!(map.maximum, peak);
                assert_eq!(map.height((body.code().len() - 1) as u32), Some(1));
                seen += 1;
            }
            _ => {}
        }
    }
    assert_eq!(seen, 4);
    assert_eq!(sigs.len(), 4);
}

#[test]
fn pinned_reflection_emit() {
    compare(ORACLE);
}

#[test]
#[ignore = "Requires .NET 10 SDK with Reflection.Emit"]
fn live_reflection_emit() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/emit.cs");
    let artifacts = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("cil-emit");
    let output = std::process::Command::new("dotnet")
        .args(["run", "--file"])
        .arg(path)
        .args(["--verbosity", "quiet", "--artifacts-path"])
        .arg(artifacts)
        .output()
        .expect("install the .NET 10 SDK for this comparison");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    compare(std::str::from_utf8(&output.stdout).unwrap());
}
