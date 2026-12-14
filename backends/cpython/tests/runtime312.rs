//! Independent tests read the selected interpreter's own opcode and dis views.
//! Only reads compiled fixtures. No rewritten bytecode is executed.
use std::process::Command;
use varcha_core::{Operand, State};
use varcha_cpython::*;

fn python(script: &str) -> String {
    let path = std::env::var_os("VARCHA_PYTHON312")
        .expect("set VARCHA_PYTHON312 to the CPython 3.12.10 executable");
    let output = Command::new(path)
        .args(["-I", "-B", "-c", script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore = "set VARCHA_PYTHON312 to CPython 3.12.10"]
fn py312_catalogue_and_runtime_effects() {
    let values = python(
        r#"
import dis, opcode, sys
assert sys.implementation.name=='cpython' and sys.version_info[:3]==(3,12,10)
baseline = {code:name for name,code in opcode.opmap.items() if code < opcode.MIN_INSTRUMENTED_OPCODE}
for code in range(256):
    name = baseline.get(code)
    print("op",code,name or "-",dis._inline_cache_entries[code] if name else 0)
    if name:
        for arg in (0,1,2,3,4,7,9,15,127,255):
            for edge in (False,True):
                delta = dis.stack_effect(code,arg if code in opcode.hasarg else None,jump=edge)
                print("stack",code,arg,int(edge),delta)
for code,names in [(173,opcode._intrinsic_1_descs),(174,opcode._intrinsic_2_descs)]:
    for arg,name in enumerate(names):
        print("intrinsic",code,arg,name)
"#,
    );
    let mut opcodes = 0;
    let mut effects = 0;
    let mut intrinsics = 0;
    for line in values.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next().unwrap();
        let code = parts.next().unwrap().parse().unwrap();
        let value = parts.next().unwrap();
        match kind {
            "op" => {
                let name = (value != "-").then_some(value);
                assert_eq!(name_for(PY312, code), name, "opcode {code}");
                assert_eq!(
                    cache_words_for(PY312, code),
                    parts.next().unwrap().parse().unwrap(),
                    "{line}"
                );
                opcodes += 1;
            }
            "stack" => {
                let arg = value.parse().unwrap();
                let taken = parts.next().unwrap() == "1";
                let expected = parts.next().unwrap().parse::<i32>().unwrap();
                let (pop, push) = stack_io_for(PY312, code, arg, Some(taken)).unwrap();
                assert_eq!(i32::from(push) - i32::from(pop), expected, "{line}");
                effects += 1;
            }
            "intrinsic" => {
                assert_eq!(
                    intrinsic_name(code, value.parse().unwrap()),
                    parts.next(),
                    "{line}"
                );
                intrinsics += 1;
            }
            _ => panic!("{line}"),
        }
    }
    assert_eq!((opcodes, effects, intrinsics), (256, 2220, 17));
}

fn unhex(data: &str) -> Vec<u8> {
    if data == "-" {
        return vec![];
    }
    (0..data.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&data[p..p + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "set VARCHA_PYTHON312 to CPython 3.12.10"]
fn py312_real_streams() {
    let samples = python(
        r#"
import sys, dis, types
assert sys.implementation.name=='cpython' and sys.version_info[:3]==(3,12,10)
def iterate(xs):
    for x in xs:
        yield from x
def collect(xs):
    return [x for x in xs if x]
def nested(xs):
    try:
        xs[0:2] = xs[3:5]
        return sorted(xs,key=str,reverse=True)
    except (ValueError,TypeError):
        return None
def check(x):
    return [x<0,x<=1,x==2,x!=3,x>4,x>=5]
class Derived:
    def call(self):
        return super().f(2) + super(Derived,self).a + self.lookup(name="ok")
async def transfer(fn, xs):
    async for x in xs:
        await fn(x)
def typed[T](x:T) -> T:
    return x
def unbound(cond):
    if cond:
        y=0
    return y
def all_code(c):
    yield c
    for inner in c.co_consts:
        if isinstance(inner,types.CodeType):
            yield from all_code(inner)
generic = compile('type Vec[T] = list[T]\nclass Box[T]:\n def set(self, x:T):\n  self.x=x\n','types','exec')
big = compile('if flag:\n' + ''.join('    v%d = %d\n' % (k,k) for k in range(310)), 'wide','exec')
samples = [f.__code__ for f in [iterate,collect,nested,check,Derived.call,transfer,typed,unbound]]
samples += [*all_code(generic),big]
for c in samples:
    print("code",c.co_code.hex(),c.co_firstlineno,c.co_exceptiontable.hex() or "-",c.co_linetable.hex())
    for i in dis.get_instructions(c):
        if i.opname != "EXTENDED_ARG":
            print(i.offset,i.opname,i.arg if i.arg is not None else "-",i.argval if i.opcode in dis.hasjrel else "-")
"#,
    );
    let (mut samples_seen, mut ops, mut units) = (0, 0, 0);
    let mut bytes = Vec::new();
    let mut pos = 0;
    for line in samples.lines() {
        let mut parts = line.split_whitespace();
        let head = parts.next().unwrap();
        if head == "code" {
            assert_eq!(pos, bytes.len());
            bytes = unhex(parts.next().unwrap());
            let first = parts.next().unwrap().parse().unwrap();
            let eh = unhex(parts.next().unwrap());
            let lines = unhex(parts.next().unwrap());
            let mut bits = vec![0; bytes.len().div_ceil(8)];
            metadata::validate_code_object(
                PY312,
                &bytes,
                Some(&eh),
                Some(&lines),
                first,
                &mut bits,
            )
            .unwrap();
            pos = 0;
            samples_seen += 1;
            units += bytes.len() / 2;
            continue;
        }
        let (i, _) = decode(PY312, &bytes[pos..], pos as u64, State::default(), true).unwrap();
        assert_eq!(
            pos + i.opcode_offset,
            head.parse::<usize>().unwrap(),
            "{line}"
        );
        assert_eq!(i.mnemonic, parts.next().unwrap());
        let arg = parts.next().unwrap();
        let target = parts.next().unwrap();
        if target != "-" {
            assert_eq!(
                i.operands(),
                &[Operand::Target(target.parse().unwrap())],
                "{line}"
            );
        }
        if arg == "-" {
            assert!(i.operands().is_empty(), "{line}");
        } else {
            let raw = arg.parse::<u32>().unwrap();
            let mut packed = 0;
            for k in (0..=i.opcode_offset).step_by(2) {
                packed = packed << 8 | u32::from(i.bytes[k + 1]);
            }
            assert_eq!(packed, raw, "{line}");
            if matches!(i.code, 106 | 116 | 141) {
                let shift = if i.code == 141 { 2 } else { 1 };
                assert_eq!(i.operands[0], Operand::Index(raw >> shift));
                for k in 0..shift {
                    assert_eq!(i.operands[1 + k], Operand::Imm(u64::from(raw >> k & 1)));
                }
            }
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 28];
            let n = encode(&i, i.ip, &mut out).unwrap();
            assert_eq!(&out[..n], i.bytes);
        }
        #[cfg(feature = "asm")]
        {
            let arg = if target != "-" {
                Argument::Target(target.parse().unwrap())
            } else if arg == "-" {
                Argument::None
            } else {
                Argument::Oparg(arg.parse().unwrap())
            };
            let mut j = assemble_for(PY312, i.code as u8, arg).unwrap();
            j.modifiers = i.modifiers;
            let mut out = [0; 28];
            let n = encode(&j, i.ip, &mut out).unwrap();
            assert_eq!(&out[..n], i.bytes);
        }
        pos += i.bytes.len();
        ops += 1;
    }
    assert_eq!(pos, bytes.len());
    assert_eq!((samples_seen, ops, units), (15, 865, 1059));
}
