use varcha_core::{Error, Flow, Operand, State};
use varcha_cpython::*;
#[test]
fn catalogue_and_split_points() {
    let mut named = 0;
    for code in 0u8..=255 {
        let mut bytes = [0; 28];
        bytes[0] = code;
        let result = decode(DEFAULT, &bytes, 0x1000, State::default(), true);
        if name(code).is_none() {
            assert_eq!(result, Err(Error::Unsupported));
            continue;
        }
        named += 1;
        if code == 0 || code == 144 {
            continue;
        }
        let (i, _) = result.unwrap();
        assert_eq!(i.code as u8, code);
        assert_eq!(i.bytes.len(), 2 + 2 * cache_words(code));
        for n in 0..i.bytes.len() {
            let input = &bytes[..n];
            assert!(matches!(
                decode(DEFAULT, input, 0x1000, State::default(), false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode(DEFAULT, input, 0x1000, State::default(), true),
                Err(Error::Truncated)
            );
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xab; 28];
            assert_eq!(
                encode(&i, i.ip, &mut []),
                Err(Error::Capacity(i.bytes.len()))
            );
            let n = encode(&i, i.ip, &mut out).unwrap();
            assert_eq!(&out[..n], i.bytes);
        }
    }
    assert_eq!(named, 110);
}
#[test]
fn typed_global_and_physical_words() {
    let bytes = [144, 1, 116, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 83, 0];
    let (i, _) = decode(DEFAULT, &bytes, 8, State::default(), true).unwrap();
    assert_eq!(word(&bytes, true).unwrap().name, "EXTENDED_ARG");
    assert_eq!(word(&bytes[4..], true).unwrap().name, "CACHE");
    assert_eq!(i.operands(), &[Operand::Index(129), Operand::Imm(1)]);
    assert_eq!(i.bytes.len(), 14);
    assert_eq!(i.opcode_offset, 2);
    assert_eq!(i.effects.push, Some(2));
    assert_eq!(i.flow, Flow::Next);
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
        assert_eq!(s, "LOAD_GLOBAL NULL + #129");
    }
}
#[test]
fn syntax_failures() {
    for (bytes, expected) in [
        (&[144, 1, 144, 2, 144, 3, 144, 4][..], Error::Range),
        (&[144, 128, 144, 0, 144, 0, 124, 0], Error::Range),
        (&[144, 1, 1, 1], Error::Invalid),
        (&[0, 0], Error::Invalid),
        (&[122, 0, 2, 0], Error::Unsupported),
        (&[5, 0], Error::Unsupported),
        (&[140, 2], Error::Overflow),
    ] {
        assert_eq!(
            decode(DEFAULT, bytes, 0, State::default(), true),
            Err(expected)
        );
    }
    assert_eq!(
        decode(DEFAULT, &[1, 0], 1, State::default(), true),
        Err(Error::Alignment)
    );
}
#[cfg(feature = "asm")]
#[test]
fn moving_jumps_preserves_targets_and_padding() {
    let mut i = assemble(110, Argument::Target(0x204)).unwrap();
    let mut out = [0x55; 12];
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(&out[..4], &[144, 1, 110, 0]);
    i.modifiers = 3;
    assert_eq!(encode(&i, 0x100, &mut out), Ok(8));
    let (moved, _) = decode(DEFAULT, &out, 0x100, State::default(), true).unwrap();
    assert_eq!(moved.operands(), &[Operand::Target(0x204)]);
    assert_eq!(moved.opcode_offset, 6);
    assert_eq!(encode(&moved, 0x400, &mut []), Err(Error::Range));
    i.modifiers = u64::MAX;
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    let b = assemble(140, Argument::Target(0)).unwrap();
    assert_eq!(encode(&b, 510, &mut out), Ok(4));
    assert_eq!(&out[..4], &[144, 1, 140, 1]);
}

#[test]
#[ignore = "independent check requires an installed CPython 3.11.9"]
fn runtime_oracle() {
    let output = std::process::Command::new("python")
        .args([
            "-I",
            "-B",
            "-c",
            r#"
import dis, sys
assert sys.version_info[:3] == (3,11,9)
for name, code in dis.opmap.items():
    for arg in (0,1,2,3,4,7,9,15,127,255):
        for edge in (False, True):
            effect=dis.stack_effect(code, arg if code>=90 else None, jump=edge)
            print(name,code,dis._inline_cache_entries[code],arg,int(edge),effect)
"#,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut seen = 0;
    for line in std::str::from_utf8(&output.stdout).unwrap().lines() {
        let mut it = line.split_whitespace();
        let symbol = it.next().unwrap();
        let byte = it.next().unwrap().parse().unwrap();
        let caches = it.next().unwrap().parse::<usize>().unwrap();
        let arg = it.next().unwrap().parse().unwrap();
        let taken = it.next() == Some("1");
        let delta = it.next().unwrap().parse::<i32>().unwrap();
        assert_eq!(name(byte), Some(symbol));
        assert_eq!(cache_words(byte), caches);
        let (pop, push) = stack_io(byte, arg, Some(taken)).unwrap();
        assert_eq!(
            push as i32 - pop as i32,
            delta,
            "{symbol} arg {arg} taken {taken}"
        );
        seen += 1;
    }
    assert_eq!(seen, 2200);
}

#[test]
#[ignore = "independent check requires an installed CPython 3.11.9"]
fn runtime_streams() {
    let output=std::process::Command::new("python").args(["-I","-B","-c", r#"
import dis, sys
assert sys.version_info[:3] == (3,11,9)
def calls(a):
    for x in a:
        if x:
            print(x.upper())
        else:
            break
    return len(a)
def nested(x):
    try:
        return x[0] + x[1] ** 2
    except IndexError:
        return None
def gen(a):
    yield from a
for fn in [calls, nested, gen, compile(chr(10).join(f'v{n}={n}' for n in range(320)), 'many', 'exec')]:
    code = fn if hasattr(fn,'co_code') else fn.__code__
    print('code',code.co_code.hex())
    for i in dis.get_instructions(code, show_caches=True, adaptive=False):
        if i.opname not in ('CACHE','EXTENDED_ARG'):
            print(i.offset, i.opname, i.argval if i.opcode in dis.hasjrel else '-')
"#]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut bytes = Vec::new();
    let mut pos = 0;
    let mut count = 0;
    for line in std::str::from_utf8(&output.stdout).unwrap().lines() {
        let mut it = line.split_whitespace();
        let first = it.next().unwrap();
        if first == "code" {
            assert_eq!(pos, bytes.len());
            let data = it.next().unwrap();
            bytes = (0..data.len())
                .step_by(2)
                .map(|p| u8::from_str_radix(&data[p..p + 2], 16).unwrap())
                .collect();
            pos = 0;
        } else {
            let (i, _) =
                decode(DEFAULT, &bytes[pos..], pos as u64, State::default(), true).unwrap();
            assert_eq!(pos + i.opcode_offset, first.parse::<usize>().unwrap());
            assert_eq!(i.mnemonic, it.next().unwrap());
            let target = it.next().unwrap();
            if target != "-" {
                assert_eq!(i.operands[0], Operand::Target(target.parse().unwrap()));
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 28];
                let n = encode(&i, i.ip, &mut out).unwrap();
                assert_eq!(&out[..n], i.bytes);
            }
            pos += i.bytes.len();
            count += 1;
        }
    }
    assert_eq!(pos, bytes.len());
    assert!(count > 640);
}
