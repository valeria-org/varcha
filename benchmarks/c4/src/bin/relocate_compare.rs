//! Relocation semantics against iced's BlockEncoder on the C4 streams.
//! Usage: relocate_compare INPUT_DIR
//!
//! Each stream moves to the three `relocate_digest` placements with
//! Varcha's `relocate` and with iced's `BlockEncoder`. Both outputs are
//! decoded instruction by instruction. For every original instruction with
//! a near branch target or an IP-relative memory target, each engine must
//! either point at the relocated copy of the instruction that started at
//! the original target, or keep the original address. Both must make the
//! same choice. Bytes may differ, since Varcha re-encodes canonically.
//! Prints one line per placement with the counts and every difference
//! class, and exits with status 1 if any difference remains.
use iced::{BlockEncoder, BlockEncoderOptions, InstructionBlock, OpKind};
use std::collections::{BTreeMap, HashMap};
use varcha::{CodeBlock, Expansion, Mapping, Memory, Operand, State, Statement, x86};

const IP: u64 = 0x1_4000_1000;

/// What a relocated reference names, relative to the original stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Choice {
    /// The relocated copy of the instruction that started at the target.
    Follows,
    /// The original address.
    Keeps,
    /// Neither: a difference to report.
    Other,
}

fn choose(got: u64, original: u64, start: Option<u64>) -> Choice {
    if start == Some(got) {
        Choice::Follows
    } else if got == original {
        Choice::Keeps
    } else {
        Choice::Other
    }
}

/// The near branch target and the IP-relative memory target of a Varcha record.
fn varcha_targets(i: &varcha::Instruction<'_>) -> (Option<u64>, Option<u64>) {
    let mut branch = None;
    let mut memory = None;
    for op in i.operands() {
        match op {
            Operand::Target(t) => branch = Some(*t),
            Operand::Mem(Memory {
                target: Some(t), ..
            }) => memory = Some(*t),
            _ => (),
        }
    }
    (branch, memory)
}

fn iced_targets(i: &iced::Instruction) -> (Option<u64>, Option<u64>) {
    let branch = (0..i.op_count())
        .any(|k| {
            matches!(
                i.op_kind(k),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        })
        .then(|| i.near_branch_target());
    let memory = i
        .is_ip_rel_memory_operand()
        .then(|| i.ip_rel_memory_address());
    (branch, memory)
}

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("INPUT_DIR"));
    let mut unexplained = 0usize;
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
        // The original stream, decoded by both engines with equal boundaries.
        let mut original = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let (i, _) = x86::decode(
                x86::DEFAULT,
                &bytes[at..],
                IP + at as u64,
                State::default(),
                true,
            )
            .unwrap();
            at += i.bytes.len();
            original.push(i);
        }
        let mut d = iced::Decoder::with_ip(64, &bytes, IP, iced::DecoderOptions::NONE);
        let mut iced_in = Vec::new();
        while d.can_decode() {
            iced_in.push(d.decode());
        }
        assert_eq!(original.len(), iced_in.len(), "{name}");
        let index: HashMap<u64, usize> = original
            .iter()
            .enumerate()
            .map(|(k, i)| (i.ip, k))
            .collect();
        for moved in [IP + 0x0100_0000, IP - 0x0080_0000, IP] {
            let n = bytes.len();
            let mut slots = vec![Statement::Data(&[]); n];
            let mut map = vec![Mapping::default(); n];
            let mut out = vec![0u8; 3 * n];
            let code = CodeBlock {
                profile: x86::DEFAULT,
                bytes: &bytes,
                ip: IP,
                base: moved,
            };
            let r =
                varcha::relocate(code, &mut slots, &mut map, &mut out).expect("varcha relocate");
            let out = &out[..r.bytes];
            let map = &map[..r.instructions];
            let block = InstructionBlock::new(&iced_in, moved);
            let iced_out = BlockEncoder::encode(
                64,
                block,
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .expect("iced relocate");
            let offsets = &iced_out.new_instruction_offsets;
            let code_i = &iced_out.code_buffer;
            let mut identical = 0usize;
            let mut lengths = 0usize;
            let mut differing: BTreeMap<(&str, usize, usize), usize> = BTreeMap::new();
            let mut compared = [0usize; 2];
            let mut classes: BTreeMap<String, (usize, String)> = BTreeMap::new();
            let mut note = |class: String, example: String| {
                let e = classes.entry(class).or_insert((0, example));
                e.0 += 1;
            };
            for (k, orig) in original.iter().enumerate() {
                let m = map[k];
                let off = offsets[k];
                if m.expansion != Expansion::None || off == u32::MAX {
                    note(
                        format!(
                            "expanded (varcha {:?}, iced {})",
                            m.expansion,
                            off == u32::MAX
                        ),
                        format!("{:#x} {}", orig.ip, orig.mnemonic),
                    );
                    continue;
                }
                let (v, _) = x86::decode(
                    x86::DEFAULT,
                    &out[m.offset..m.offset + m.len],
                    m.ip,
                    State::default(),
                    true,
                )
                .unwrap();
                let ip_i = moved + u64::from(off);
                let mut di = iced::Decoder::with_ip(
                    64,
                    &code_i[off as usize..],
                    ip_i,
                    iced::DecoderOptions::NONE,
                );
                let i = di.decode();
                if v.bytes == &code_i[off as usize..off as usize + i.len()] {
                    identical += 1;
                } else {
                    *differing
                        .entry((orig.mnemonic, v.bytes.len(), i.len()))
                        .or_insert(0) += 1;
                }
                lengths += usize::from(v.bytes.len() != i.len());
                let (ob, om) = varcha_targets(orig);
                let (vb, vm) = varcha_targets(&v);
                let (ib, im) = iced_targets(&i);
                for (slot, (o, (vt, it))) in
                    [(ob, (vb, ib)), (om, (vm, im))].into_iter().enumerate()
                {
                    let Some(o) = o else {
                        if vt.is_some() || it.is_some() {
                            note(
                                format!("target appears ({slot})"),
                                format!("{:#x} {}", orig.ip, orig.mnemonic),
                            );
                        }
                        continue;
                    };
                    let (Some(vt), Some(it)) = (vt, it) else {
                        note(
                            format!("target lost ({slot})"),
                            format!("{:#x} {}", orig.ip, orig.mnemonic),
                        );
                        continue;
                    };
                    let start = index.get(&o).copied();
                    let cv = choose(vt, o, start.map(|j| map[j].ip));
                    let ci = choose(
                        it,
                        o,
                        start.and_then(|j| {
                            (offsets[j] != u32::MAX).then(|| moved + u64::from(offsets[j]))
                        }),
                    );
                    compared[slot] += 1;
                    let kind = if slot == 0 { "branch" } else { "ip-relative" };
                    let site = match start {
                        Some(_) => "start",
                        None if o >= IP && o < IP + n as u64 => "inside",
                        None => "outside",
                    };
                    let class = format!("{kind} {site}: varcha {cv:?}, iced {ci:?}");
                    note(class, format!("{:#x} {} -> {o:#x}", orig.ip, orig.mnemonic));
                }
            }
            let mut line = format!(
                "{name} {moved:#x} instructions={} identical={identical} other_length={lengths} bytes={}/{} branches={} ip_relative={}",
                original.len(),
                out.len(),
                code_i.len(),
                compared[0],
                compared[1]
            );
            for (class, (count, example)) in &classes {
                let agreed = class.ends_with("Follows, iced Follows")
                    || class.ends_with("Keeps, iced Keeps");
                if !agreed {
                    unexplained += count;
                }
                line.push_str(&format!(
                    "\n  {count:>7} {class}{}",
                    if agreed {
                        String::new()
                    } else {
                        format!("  e.g. {example}")
                    }
                ));
            }
            let mut top: Vec<_> = differing.into_iter().collect();
            top.sort_by_key(|&(key, count)| (std::cmp::Reverse(count), key));
            let top: Vec<String> = top
                .iter()
                .take(6)
                .map(|((m, a, b), c)| format!("{m} {a}/{b} bytes x{c}"))
                .collect();
            line.push_str(&format!("\n  bytes differ, most often: {}", top.join(", ")));
            println!("{line}");
        }
    }
    println!("unexplained differences: {unexplained}");
    std::process::exit(i32::from(unexplained != 0));
}
