//! Read the independent expected operands. Check the actual emitted fields
//! through the pinned decoder, including the final branch layout.
use super::*;
use iced::OpKind;
use input::number;

pub(super) fn check_zero(mode: u32) {
    let mut slots = [varcha::Statement::Data(&[]); 5];
    let mut a = Assembler::with_storage(Profile { mode, ..DEFAULT }, &mut slots).unwrap();
    let first = a.label().unwrap();
    let second = a.label().unwrap();
    a.bind(first).unwrap();
    a.data(&[]).unwrap();
    a.bind(second).unwrap();
    let mut map = [varcha::Mapping::default(); 5];
    assert_eq!(
        a.assemble_into(0x100, &mut map, &mut [], varcha::Options::default()),
        Ok(0)
    );
    assert_eq!(map[0].ip, map[2].ip);
}

pub(super) fn check_layout(i: &Instruction<'_>, label: bool, options: u32, code: iced::Code) {
    use varcha::{BranchPolicy, Mapping, Options, Statement};
    for forward in [false, true] {
        if forward && !label {
            break;
        }
        let mut slots = [Statement::Data(&[]); 4];
        let mut a = Assembler::with_storage(i.profile, &mut slots).unwrap();
        if label {
            let t = a.label().unwrap();
            if !forward {
                a.bind(t).unwrap()
            }
            a.reference(i, 0, t).unwrap();
            if forward {
                a.nop().unwrap();
                a.bind(t).unwrap()
            }
        } else {
            a.exact(i).unwrap()
        }
        let mut map = [Mapping::default(); 4];
        let mut bytes = [0; 24];
        let n = a
            .assemble_into(
                0,
                &mut map,
                &mut bytes,
                Options {
                    branches: BranchPolicy::Direct,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut d = Decoder::new(i.profile.mode, &bytes[..n], options);
        let first = d.decode();
        let destination = if label {
            if forward { n as u64 } else { 0 }
        } else {
            0x31d0
        };
        if label {
            assert_eq!(first.code(), code);
            assert_eq!(first.near_branch_target(), destination);
            if forward {
                assert_eq!(d.decode().mnemonic(), iced::Mnemonic::Nop)
            }
        } else {
            assert_eq!(first.code().as_short_branch(), code.as_short_branch());
            if d.can_decode() {
                let skip = d.decode();
                let jump = d.decode();
                assert_eq!(skip.mnemonic(), iced::Mnemonic::Jmp);
                assert_eq!(jump.mnemonic(), iced::Mnemonic::Jmp);
                assert_eq!(first.near_branch_target(), jump.ip());
                assert_eq!(skip.near_branch_target(), n as u64);
                assert_eq!(jump.near_branch_target(), destination);
            } else {
                assert_eq!(first.near_branch_target(), destination);
            }
        }
        assert!(!d.can_decode());
    }
}

impl Row<'_> {
    pub(super) fn matches(&self, i: &iced::Instruction) -> bool {
        if self.expected.starts_with("add_op_mask(") != i.has_op_mask()
            || i.has_op_mask() && i.op_mask() != iced::Register::K1
            || self.flags.contains("BROADCAST") != i.is_broadcast()
            || i.zeroing_masking()
        {
            return false;
        }
        let Some((_, tail)) = self.expected.split_once("Code::") else {
            if self.method.contains("maskmov") {
                for (n, arg) in self.args.split(", ").enumerate() {
                    if !format!("{:?}", i.op_register(n as u32 + 1)).eq_ignore_ascii_case(arg) {
                        return false;
                    }
                }
            }
            return self
                .expected
                .contains(&format!("with_{}({}", self.method, self.mode))
                && i.op_kinds().any(|k| match self.mode {
                    16 => matches!(
                        k,
                        OpKind::MemorySegSI | OpKind::MemorySegDI | OpKind::MemoryESDI
                    ),
                    32 => matches!(
                        k,
                        OpKind::MemorySegESI | OpKind::MemorySegEDI | OpKind::MemoryESEDI
                    ),
                    _ => matches!(
                        k,
                        OpKind::MemorySegRSI | OpKind::MemorySegRDI | OpKind::MemoryESRDI
                    ),
                });
        };
        let mut rest = &tail[expected_code(self.expected).len()..];
        for n in 0..i.op_count() {
            let Some(operand) = rest.strip_prefix(", ") else {
                return false;
            };
            if let Some(mem) = operand.strip_prefix("MemoryOperand::") {
                let (expr, end) = mem.split_once(')').unwrap();
                rest = end;
                if i.op_kind(n) != OpKind::Memory {
                    return false;
                }
                if let Some(s) = expr.strip_prefix("with_displ(") {
                    let (disp, len) = s.split_once(", ").unwrap();
                    if i.memory_displacement64() != number(disp)
                        || u64::from(i.memory_displ_size()) != number(len)
                        || i.memory_base() != iced::Register::None
                        || i.memory_index() != iced::Register::None
                    {
                        return false;
                    }
                } else {
                    let addr = format!(
                        "new(Register::{:?}, Register::{:?}, {}, 0x0i64, 0, {}, Register::None",
                        i.memory_base(),
                        i.memory_index(),
                        i.memory_index_scale(),
                        i.is_broadcast()
                    );
                    if expr != addr
                        || i.memory_displacement64() != 0
                        || i.segment_prefix() != iced::Register::None
                    {
                        return false;
                    }
                }
                continue;
            }
            let pos = operand.find([',', ')']).unwrap();
            rest = &operand[pos..];
            let literal = &operand[..pos];
            if let Some(s) = literal.strip_prefix("Register::") {
                let got = format!("{:?}", i.op_register(n));
                if i.op_kind(n) != OpKind::Register
                    || got != s
                        && !(self.method == "arpl"
                            && got.trim_start_matches('E') == s.trim_start_matches('E'))
                {
                    return false;
                }
            } else if self.flags.contains("BRANCH") {
                let target = if literal == "FIRST_LABEL_ID" {
                    u64::from(self.method == "jmpe")
                } else {
                    number(literal)
                };
                if i.near_branch_target() != target {
                    return false;
                }
            } else {
                let bits = match i.op_kind(n) {
                    OpKind::Immediate8 | OpKind::Immediate8_2nd => 8,
                    OpKind::Immediate16 | OpKind::Immediate8to16 => 16,
                    OpKind::Immediate32 | OpKind::Immediate8to32 => 32,
                    OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => 64,
                    _ => return false,
                };
                if (i.immediate(n) ^ number(literal)) & (u64::MAX >> (64 - bits)) != 0 {
                    return false;
                }
            }
        }
        rest.starts_with(')')
    }
}
pub(super) fn expected_code(text: &str) -> &str {
    text.split_once("Code::")
        .map(|(_, tail)| tail.split([',', ')']).next().unwrap())
        .unwrap_or_default()
}

// Manual XBEGIN tests are the only public name absent from instr{16,32,64}.rs.
// Read the six pinned constructor expectations in addition to those files.
pub(super) fn manual(folder: &Path, report: bool, requests: bool) {
    let text = std::fs::read_to_string(folder.join("tests/mod.rs")).unwrap();
    assert!(text.contains("const FIRST_LABEL_ID: u64 = 1;"));
    for (name, arg, value) in [
        ("label", "lbl", "FIRST_LABEL_ID"),
        ("offset", "12752", "12752"),
    ] {
        let body = text
            .split_once(&format!("fn test_xbegin_{name}()"))
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        assert_eq!(body.matches(&format!("a.xbegin({arg})")).count(), 3);
        for mode in [16, 32, 64] {
            let reference = format!("Instruction::with_xbegin({mode}, {value})");
            assert!(body.contains(&reference));
            let label = arg == "lbl";
            let target = if label { 0 } else { number(arg) };
            let p = Profile { mode, ..DEFAULT };
            let expected = iced::Instruction::with_xbegin(mode, target).unwrap();
            let i = select(
                p,
                Mnemonic::named("xbegin").unwrap(),
                &[Operand::Target(target)],
                Modifiers::NONE,
            )
            .unwrap();
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            let got = Decoder::new(mode, &out[..n], D::NONE).decode();
            assert_eq!(got.code(), expected.code());
            assert_eq!(got.len(), n);
            assert_eq!(got.near_branch_target(), target);
            check_layout(&i, label, D::NONE, expected.code());
            if requests {
                Request::new(mode, "xbegin").write(
                    "xbegin",
                    &[Operand::Target(target)],
                    0,
                    Ok(Some(&i)),
                );
            }
            if report {
                println!(
                    "manual\t{mode}\tmod.rs\t-\txbegin\t{arg}\t{:?}\t{:?}\t{name}",
                    got.code(),
                    expected.code()
                );
            }
        }
    }
}
