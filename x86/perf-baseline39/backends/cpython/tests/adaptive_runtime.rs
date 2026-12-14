//! Pinned dis and opcode references. The only live bytecode is inspected
//! from already-loaded frozen importlib functions. No fixture is called.
use std::process::Command;
use varcha_core::{Operand, Profile, State};
use varcha_cpython::*;

const ORACLE: &str = r#"
import dis, opcode, sys
assert sys.implementation.name == 'cpython'
assert tuple(sys.version_info[:3]) == tuple(map(int, sys.argv[1].split('.')))
for op in range(256):
    name = dis._all_opname[op]
    if name.startswith('<') or name.startswith('INSTRUMENTED_'):
        print('slot', op, '-')
        continue
    base = dis._deoptop(op)
    cache = opcode._cache_format.get(opcode.opname[base], {})
    fields = ','.join('%s:%d' % entry for entry in cache.items())
    size = opcode._inline_cache_entries[base]
    print('slot', op, name, base, size, fields or '-')
    if op == base:
        continue
    for arg in (0,1,2,3,4,7,9,15,127,255):
        for edge in (False, True):
            value = arg if base >= opcode.HAVE_ARGUMENT else None
            print('effect', op, arg, int(edge), dis.stack_effect(base, value, jump=edge))

    # Artificial words go only to dis. Values in the cache can resemble
    # prefixes or monitoring instructions. Do not construct a code object.
    arg = 40 if base == 107 and sys.version_info.minor == 12 else 1
    if base in opcode.hasname:
        arg = 7
    suffix = [124, 3] if base == opcode.EXTENDED_ARG else []
    raw = bytes([op,arg] + [237,144] * size + suffix)
    canonical = bytes([base,arg] + [0,0] * size + suffix)
    rows = list(dis._get_instructions_bytes(raw, show_caches=True, varname_from_oparg=str,
                                            names=list(map(str, range(16))), co_consts=range(16)))
    assert len(rows) == len(raw) // 2 and rows[0].opname == name
    assert all(r.opname == 'CACHE' for r in rows[1:1+size])
    ins = rows[-1] if suffix else rows[0]
    op = dis._deoptop(ins.opcode)
    target = ins.argval if op in dis.hasjrel else '-'
    if ins.arg is None:
        operand = '-'
    elif op in dis.hasjrel:
        operand = 'T%d' % target
    elif op in opcode.hasname + opcode.haslocal + opcode.hasconst:
        operand = 'I%s' % ins.argval
        if ins.argrepr.startswith('NULL'):
            operand += ',U1'
        if opcode.opname[op] == 'LOAD_SUPER_ATTR':
            operand += ',U1'
    elif op in opcode.hascompare:
        operand = 'U%d' % opcode.cmp_op.index(ins.argval)
        if sys.version_info.minor == 12:
            operand += ',U%d' % (ins.arg & 15)
    else:
        operand = 'U%d' % ins.arg
    print('synthetic',raw.hex(),canonical.hex(),ins.offset,ins.opcode,
          ins.arg if ins.arg is not None else '-',target,operand)

# Read six existing startup snapshots. The selected functions have already
# been loaded by the interpreter. Do not call them to force specialization.
frozen = vars(sys.modules['_frozen_importlib'])
for name in ('_get_module_lock', '_init_module_attrs', '_load_unlocked',
             '_find_spec', '_find_and_load_unlocked', '_find_and_load'):
    co = frozen[name].__code__
    raw = co._co_code_adaptive
    rows = list(dis.get_instructions(co, adaptive=True, show_caches=True))
    assert raw == co._co_code_adaptive and 2*len(rows) == len(raw)
    print('stream', name, raw.hex(), co.co_code.hex(), co.co_firstlineno,
          co.co_exceptiontable.hex() or '-', co.co_linetable.hex() or '-')
    for ins in rows:
        base = dis._deoptop(ins.opcode)
        if base in (opcode.opmap['CACHE'], opcode.EXTENDED_ARG):
            continue
        target = ins.argval if base in dis.hasjrel else '-'
        print('step', ins.offset, ins.opcode, ins.arg if ins.arg is not None else '-', target)
"#;

fn unhex(data: &str) -> Vec<u8> {
    if data == "-" {
        return Vec::new();
    }
    (0..data.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&data[p..p + 2], 16).unwrap())
        .collect()
}

fn step(profile: Profile, data: &[u8], pos: usize, fields: &[&str]) -> usize {
    let (i, _) = decode(profile, &data[pos..], pos as u64, State::default(), true).unwrap();
    let offset = fields[0].parse::<usize>().unwrap();
    assert_eq!(pos + i.opcode_offset, offset);
    assert_eq!(i.code, fields[1].parse::<u32>().unwrap());
    let arg = data[pos + 1..=offset + 1]
        .iter()
        .step_by(2)
        .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    if fields[2] == "-" {
        assert!(i.operands().is_empty());
    } else {
        assert_eq!(arg, fields[2].parse::<u32>().unwrap());
        assert!(!i.operands().is_empty());
    }
    let target = match i.operands[0] {
        Operand::Target(t) => Some(t),
        _ => None,
    };
    assert_eq!(target, fields[3].parse().ok());
    i.bytes.len()
}

fn verify_stream(profile: Profile, raw: &[u8], canonical: &[u8]) {
    let mut baseline = vec![0xcc; raw.len()];
    let n = deoptimize_stream(profile, raw, 0, &mut baseline).unwrap();
    assert_eq!(n, canonical.len());
    assert_eq!(baseline, canonical);
    #[cfg(feature = "encode")]
    {
        let mut offset = 0;
        while offset < raw.len() {
            let (i, _) = decode(
                profile,
                &raw[offset..],
                offset as u64,
                State::default(),
                true,
            )
            .unwrap();
            let edited = deoptimize(&i).unwrap();
            let mut out = [0x55; 28];
            let size = encode(&edited, edited.ip, &mut out).unwrap();
            assert_eq!(size, i.bytes.len());
            assert_eq!(out[..size], canonical[offset..offset + size]);
            offset += size;
        }
    }
}

fn compare(profile: Profile, version: &str, specializations: usize) {
    let path = if profile == PY312_ADAPTIVE {
        std::env::var_os("VARCHA_PYTHON312").expect("set VARCHA_PYTHON312 to CPython 3.12.10")
    } else {
        "python".into()
    };
    let output = Command::new(path)
        .args(["-I", "-B", "-c", ORACLE, version])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    let (mut slots, mut effects, mut synthetic) = (0, 0, 0);
    let (mut streams, mut words, mut logical, mut hot) = (0, 0, 0, 0);
    let mut raw = Vec::new();
    let mut pos = 0;
    for line in output.lines() {
        let row: Vec<_> = line.split_whitespace().collect();
        match row[0] {
            "slot" => {
                let code = row[1].parse::<u8>().unwrap();
                assert_eq!(
                    name_for(profile, code),
                    (row[2] != "-").then_some(row[2]),
                    "{line}"
                );
                let base = row.get(3).map(|s| s.parse().unwrap());
                assert_eq!(baseline_opcode(profile, code), base, "{line}");
                if base.is_some() {
                    let fields = cache_layout(profile, code)
                        .unwrap()
                        .iter()
                        .map(|f| format!("{}:{}", f.name, f.words))
                        .collect::<Vec<_>>()
                        .join(",");
                    assert_eq!(
                        cache_words_for(profile, code),
                        row[4].parse().unwrap(),
                        "{line}"
                    );
                    assert_eq!(
                        if fields.is_empty() { "-" } else { &fields },
                        row[5],
                        "{line}"
                    );
                }
                slots += 1;
            }
            "effect" => {
                let code = row[1].parse().unwrap();
                let arg = row[2].parse().unwrap();
                let (pop, push) = stack_io_for(profile, code, arg, Some(row[3] == "1")).unwrap();
                assert_eq!(
                    i32::from(push) - i32::from(pop),
                    row[4].parse::<i32>().unwrap(),
                    "{line}"
                );
                effects += 1;
            }
            "synthetic" => {
                let sample = unhex(row[1]);
                verify_stream(profile, &sample, &unhex(row[2]));
                assert_eq!(step(profile, &sample, 0, &row[3..]), sample.len());
                let (i, _) = decode(profile, &sample, 0, State::default(), true).unwrap();
                let operands = i
                    .operands()
                    .iter()
                    .map(|operand| match operand {
                        Operand::Target(t) => format!("T{t}"),
                        Operand::Index(n) => format!("I{n}"),
                        Operand::Imm(n) => format!("U{n}"),
                        _ => panic!("unexpected operand"),
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                assert_eq!(
                    if operands.is_empty() { "-" } else { &operands },
                    row[7],
                    "{line}"
                );
                synthetic += 1;
            }
            "stream" => {
                assert_eq!(pos, raw.len());
                raw = unhex(row[2]);
                let baseline = unhex(row[3]);
                verify_stream(profile, &raw, &baseline);
                let mut scratch = vec![0; raw.len().div_ceil(8)];
                let eh = unhex(row[5]);
                let line_table = unhex(row[6]);
                metadata::validate_code_object(
                    profile,
                    &raw,
                    Some(&eh),
                    Some(&line_table),
                    row[4].parse().unwrap(),
                    &mut scratch,
                )
                .unwrap();
                pos = 0;
                words += raw.len() / 2;
                streams += 1;
            }
            "step" => {
                let code = row[2].parse::<u8>().unwrap();
                hot += usize::from(baseline_opcode(profile, code) != Some(code));
                pos += step(profile, &raw, pos, &row[1..]);
                logical += 1;
            }
            _ => panic!("unexpected row"),
        }
    }
    assert_eq!(pos, raw.len());
    assert_eq!(
        (slots, effects, synthetic),
        (256, specializations * 20, specializations)
    );
    assert_eq!(streams, 6);
    assert!(
        hot > 0,
        "no specialized instruction found in the startup snapshots"
    );
    eprintln!(
        "{version}: {slots} slots, {effects} net effects, {synthetic} artificial samples, {streams} startup streams with {logical} logical instructions in {words} words, {hot} specialized sites"
    );
}

#[test]
#[ignore = "requires CPython 3.11.9 on PATH as python"]
fn py311_adaptive_reference() {
    compare(PY311_ADAPTIVE, "3.11.9", 71);
}

#[test]
#[ignore = "set VARCHA_PYTHON312 to CPython 3.12.10"]
fn py312_adaptive_reference() {
    compare(PY312_ADAPTIVE, "3.12.10", 64);
}
