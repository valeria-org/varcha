//! Independent, optional comparison using metadata and opcode descriptors
//! from the installed .NET SDK. Neither side executes inspected methods.
use std::{collections::HashMap, path::Path, process::Command};
use varcha_cil::{
    DEFAULT, RAW_PREFIXES, STATIC_VIRTUAL, Signature, Token, decode, effects_with, encode,
    method::{Handler, Header, MethodBody},
    tokens,
};
use varcha_core::{Profile, State};

const GROUP: Profile = DEFAULT.with_options(STATIC_VIRTUAL);
const RAW: Profile = DEFAULT.with_options(STATIC_VIRTUAL | RAW_PREFIXES);

#[derive(Default, Debug)]
struct Counts {
    signature_errors: usize,
    stack_errors: usize,
    signatures: usize,
    definitions: usize,
    members: usize,
    standalone: usize,
    method_specs: usize,
    bodies: usize,
    clauses: usize,
    instructions: usize,
    grouped: usize,
    reachable: usize,
    references: usize,
    calls: usize,
    indirect: usize,
    constructors: usize,
    returns: usize,
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (bytes, tail) = self.0.split_at(n);
        self.0 = tail;
        bytes
    }
    fn byte(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn word(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn span(&mut self) -> &'a [u8] {
        let len = self.word() as usize;
        self.take(len)
    }
    fn arity(&mut self) -> Option<u16> {
        let value = self.word();
        (value != u32::MAX).then(|| u16::try_from(value).unwrap())
    }

    fn check(&mut self, counts: &mut Counts) {
        let mut signatures = HashMap::new();
        loop {
            let tag = self.byte();
            if tag == b'E' {
                break;
            }
            let id = self.word();
            match tag {
                b'S' => {
                    let blob = self.span();
                    let expected = Signature {
                        parameters: u16::try_from(self.word()).unwrap(),
                        has_this: self.byte() != 0,
                        explicit_this: self.byte() != 0,
                        returns_value: self.byte() != 0,
                    };
                    let actual = Signature::parse(blob);
                    if actual != Ok(expected) {
                        if counts.signature_errors < 8 {
                            eprintln!(
                                "Signature {id:08x}, {blob:02x?} {actual:?} expected {expected:?}"
                            );
                        }
                        counts.signature_errors += 1;
                    }
                    assert!(signatures.insert(id, expected).is_none());
                    counts.signatures += 1;
                    match id >> 24 {
                        0x06 => counts.definitions += 1,
                        0x0a => counts.members += 1,
                        0x11 => counts.standalone += 1,
                        _ => panic!("unexpected signature owner {id:x}"),
                    }
                }
                b'G' => {
                    let parent = self.word();
                    assert!(signatures.insert(id, signatures[&parent]).is_none());
                    counts.method_specs += 1;
                }
                b'B' => self.body(id, &signatures, counts),
                _ => panic!("unexpected record {tag}"),
            }
        }
        assert!(self.0.is_empty());
    }

    fn body(&mut self, id: u32, signatures: &HashMap<u32, Signature>, counts: &mut Counts) {
        let raw = self.span();
        let body = MethodBody::parse(raw).unwrap_or_else(|e| panic!("body {id:08x} {e:?}"));
        assert_eq!(body.bytes().len(), raw.len(), "size {id:08x}");
        let limit = self.word();
        let init = self.byte() != 0;
        let local = self.word();
        let mut expected = Vec::new();
        let mut offsets = Vec::new();
        if local != 0 {
            expected.push((7, local));
            offsets.push(8);
        }
        let header = match body.header() {
            Header::Tiny => (8, false, 0),
            Header::Fat {
                max_stack,
                init_locals,
                local_signature,
            } => (u32::from(max_stack), init_locals, local_signature),
        };
        assert_eq!(header, (limit, init, local), "header {id:08x}");
        let n = self.word() as usize;
        assert_eq!(body.clauses().count(), n);
        // PEReader gives us region order and kind; derive the physical
        // trailing data-field offsets directly from the raw section headers.
        let start = if raw[0] & 3 == 2 {
            1
        } else {
            usize::from(raw[1] >> 4) * 4
        };
        let mut section = (start + body.code().len()).next_multiple_of(4);
        let mut data_offsets = Vec::new();
        while section < raw.len() {
            let size = u32::from_le_bytes(raw[section..section + 4].try_into().unwrap()) >> 8;
            let stride = if raw[section] & 0x40 != 0 { 24 } else { 12 };
            assert!(size >= 4);
            let end = section + size as usize;
            data_offsets.extend((section + stride..end).step_by(stride));
            section = end;
        }
        assert_eq!(data_offsets.len(), n);
        for (clause, data_offset) in body.clauses().zip(data_offsets) {
            let kind = self.byte();
            for range in [clause.protected, clause.handler] {
                assert_eq!(range.start, self.word());
                assert_eq!(range.end - range.start, self.word());
            }
            let data = self.word();
            let handler = match kind {
                0 => {
                    expected.push((1, data));
                    offsets.push(data_offset);
                    Handler::Catch(data)
                }
                1 => Handler::Filter(data),
                2 => Handler::Finally,
                4 => Handler::Fault,
                _ => panic!("exception kind {kind}"),
            };
            assert_eq!(clause.kind, handler, "exception {id:08x}");
        }
        counts.clauses += n;
        let code = body.code();
        assert_eq!(code.len(), self.word() as usize);
        let owner = signatures[&id];
        let resolve = |t: Token| Ok(signatures.get(&t.value).copied());
        let mut boundaries = Vec::new();
        let mut encoded = vec![0; code.len()];
        let mut ip = 0;
        while ip < code.len() {
            boundaries.push(ip as u32);
            let op = u32::from(u16::from_le_bytes(self.take(2).try_into().unwrap()));
            let end = self.word() as usize;
            let kind = self.byte();
            let token = (kind != 0).then(|| (kind, self.word()));
            let arity = (self.arity(), self.arity());
            let i = decode(RAW, &code[ip..], ip as u64, State::default(), true)
                .unwrap_or_else(|e| panic!("opcode {id:08x}+{ip:x} {e:?}"))
                .0;
            assert_eq!(
                (i.code, ip + i.bytes.len()),
                (op, end),
                "boundary {id:08x}+{ip:x}"
            );
            let actual =
                tokens(&i).unwrap_or_else(|e| panic!("token {id:08x}+{ip:x} {token:?} {e:?}"));
            assert!(
                actual.map(|t| (t.kind as u8, t.value)).eq(token),
                "reference {id:08x}+{ip:x}"
            );
            expected.extend(token);
            if token.is_some() {
                offsets.push(start + end - 4);
            }
            assert_eq!(
                encode(&i, i.ip, &mut encoded[ip..end]),
                Ok(end - ip),
                "encode {id:08x}+{ip:x}"
            );
            let e = effects_with(&i, Some(owner), None, resolve)
                .unwrap_or_else(|e| panic!("effects {id:08x}+{ip:x} {token:?} {e:?}"));
            assert_eq!((e.pop, e.push), arity, "{} {id:08x}+{ip:x}", i.mnemonic);
            match op {
                0x28 | 0x6f => counts.calls += 1,
                0x29 => counts.indirect += 1,
                0x73 => counts.constructors += 1,
                0x2a => counts.returns += 1,
                _ => {}
            }
            ip = end;
            counts.instructions += 1;
        }
        let mut actual = vec![];
        assert_eq!(encoded, code, "re-encode {id:08x}");
        let seen = body
            .visit_tokens(GROUP, |t| {
                actual.push((t.kind as u8, t.value));
                Ok(())
            })
            .unwrap_or_else(|e| panic!("grouped tokens {id:08x} {e:?}"));
        assert_eq!(seen, expected.len());
        assert_eq!(actual, expected, "grouped references {id:08x}");
        let mut scratch = vec![0; body.stack_scratch().unwrap()];
        let mut positions = Vec::new();
        body.visit_token_sites(GROUP, |site| {
            positions.push(site.offset);
            Ok(())
        })
        .unwrap();
        assert_eq!(positions, offsets, "token offsets {id:08x}");
        let mut patched = raw.to_vec();
        let mut values = Vec::new();
        for ((_, value), at) in expected.iter().copied().zip(offsets) {
            assert_eq!(raw[at..at + 4], value.to_le_bytes());
            // Same-table synthetic rows only. Never resolve or execute them.
            let value = if value & 0xffffff == 0xffffff {
                value - 1
            } else {
                value + 1
            };
            values.push(value);
            patched[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let mut edited = vec![0; raw.len()];
        let n = body
            .replace_tokens(GROUP, &values, &mut scratch, &mut edited)
            .unwrap();
        assert_eq!(n, raw.len());
        assert_eq!(edited, patched, "token replacements {id:08x}");
        let groups = body
            .validate(GROUP, &mut scratch)
            .unwrap_or_else(|e| panic!("boundaries {id:08x} {e:?}"));
        let stack = match body.analyze_stack(GROUP, owner, resolve, &mut scratch) {
            Ok(stack) => stack,
            Err(error) => {
                if counts.stack_errors < 8 {
                    eprintln!("Stack {id:08x} {error:?}");
                }
                counts.stack_errors += 1;
                self.take(4 * boundaries.len());
                return;
            }
        };
        assert!(stack.reachable <= groups && u32::from(stack.maximum) <= limit);
        assert_eq!(stack.height(0), Some(0));
        let mut reachable = 0;
        let mut peak = 0;
        for at in boundaries {
            let expected = self.arity();
            if let Some(height) = expected {
                reachable += 1;
                peak = peak.max(height);
            }
            assert_eq!(stack.height(at), expected, "height {id:08x}+{at:x}");
        }
        assert_eq!(
            (stack.reachable, stack.maximum),
            (reachable, peak),
            "stack {id:08x}"
        );
        counts.bodies += 1;
        counts.grouped += groups;
        counts.reachable += stack.reachable;
        counts.references += seen;
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let build = root.join("../../target/cil_reference");
    let files: Vec<_> = std::env::args_os().skip(1).collect();
    assert!(
        !files.is_empty(),
        "Supply one or more paths to managed assemblies"
    );
    let status = Command::new("dotnet")
        .arg("build")
        .arg(root.join("Reader.csproj"))
        .args(["--configuration", "Release", "--artifacts-path"])
        .arg(&build)
        .status()
        .expect(".NET 10 SDK");
    assert!(status.success());
    let mut counts = Counts::default();
    for file in files {
        println!("Checking {}", Path::new(&file).display());
        let result = Command::new("dotnet")
            .arg(build.join("bin/Reader/release/Reader.dll"))
            .arg(file)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Reader(&result.stdout).check(&mut counts);
    }
    assert!(counts.bodies != 0 && counts.signatures != 0);
    println!("{counts:#?}");
    assert_eq!(counts.signature_errors + counts.stack_errors, 0);
}
