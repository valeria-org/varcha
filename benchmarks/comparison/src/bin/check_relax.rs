//! Independent AMD64 scalar and vector memory relocation check against iced's BlockEncoder.
//! Decode and re-encode data only. No sample is executed.
use iced::{
    BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, Encoder, InstructionBlock,
    Mnemonic, Register,
};
use std::collections::BTreeSet;
use varcha::{x86, *};

const SOURCE: u64 = 0x1234_5678;
const BASE: u64 = 0x1_0000_0000_0000;

#[derive(Default, Debug, Eq, PartialEq)]
struct Counts {
    sources: usize,
    locked: usize,
    trailing: usize,
    rip: usize,
    eip: usize,
    range: usize,
    exact: usize,
    prefixes: usize,
}

fn scalar(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Add | Adc
            | Sub
            | Sbb
            | And
            | Or
            | Xor
            | Cmp
            | Test
            | Not
            | Neg
            | Inc
            | Dec
            | Mul
            | Imul
            | Div
            | Idiv
            | Xchg
            | Xadd
            | Cmpxchg
            | Cmpxchg8b
            | Cmpxchg16b
            | Mov
            | Movsx
            | Movzx
            | Movsxd
            | Lea
            | Bsf
            | Bsr
            | Popcnt
            | Tzcnt
            | Lzcnt
            | Rol
            | Ror
            | Rcl
            | Rcr
            | Sal
            | Shl
            | Shr
            | Sar
            | Shld
            | Shrd
            | Cmova
            | Cmovae
            | Cmovb
            | Cmovbe
            | Cmove
            | Cmovg
            | Cmovge
            | Cmovl
            | Cmovle
            | Cmovne
            | Cmovno
            | Cmovnp
            | Cmovns
            | Cmovo
            | Cmovp
            | Cmovs
            | Seta
            | Setae
            | Setb
            | Setbe
            | Sete
            | Setg
            | Setge
            | Setl
            | Setle
            | Setne
            | Setno
            | Setnp
            | Setns
            | Seto
            | Setp
            | Sets
    )
}

// Enumerate both primary opcode maps. Keep the forms selected by iced,
// including /r and opcode extensions, deduplicating redundant prefixes.
fn sources() -> BTreeSet<Vec<u8>> {
    let mut cases = BTreeSet::new();
    for (op, f3) in
        (0..512u16)
            .map(|op| (op, false))
            .chain([(0x1b8, true), (0x1bc, true), (0x1bd, true)])
    {
        for reg in 0..8 {
            for addr in [false, true] {
                for lock in [false, true] {
                    for size in [&[][..], &[0x66], &[0x48], &[0x44], &[0x4c]] {
                        let mut raw = Vec::new();
                        if lock {
                            raw.push(0xf0);
                        }
                        if addr {
                            raw.push(0x67);
                        }
                        if f3 {
                            raw.push(0xf3);
                        }
                        raw.extend_from_slice(size);
                        if op >= 256 {
                            raw.push(0x0f);
                        }
                        raw.extend([
                            op as u8,
                            5 | (reg << 3),
                            0x45,
                            0x23,
                            0,
                            0,
                            0x91,
                            0x82,
                            0x73,
                            0xe4,
                        ]);
                        let inst =
                            Decoder::with_ip(64, &raw, SOURCE, DecoderOptions::NONE).decode();
                        if !inst.is_ip_rel_memory_operand()
                            || !scalar(inst.mnemonic())
                            || inst.segment_prefix() != Register::None
                            || inst.has_xacquire_prefix()
                            || inst.has_xrelease_prefix()
                        {
                            continue;
                        }
                        let mut e = Encoder::new(64);
                        e.encode(&inst, SOURCE).unwrap();
                        cases.insert(e.take_buffer());
                    }
                }
            }
        }
    }
    cases
}

fn check(bytes: &[u8], counts: &mut Counts, codes: &mut BTreeSet<u32>) {
    let mut decoder = Decoder::with_ip(64, bytes, SOURCE, DecoderOptions::NONE);
    let mut mem = decoder.decode();
    let offsets = decoder.get_constant_offsets(&mem);
    let source_eip = mem.memory_base() == Register::EIP;
    let rip_len = bytes.len() - usize::from(source_eip);
    let v = step(x86::DEFAULT, bytes, SOURCE, State::default(), true)
        .unwrap()
        .0;
    assert!(
        v.available && v.bytes == bytes,
        "{bytes:02x?} {mem:?} {v:?}"
    );
    let operand = v
        .operands()
        .iter()
        .position(|o| matches!(o, Operand::Mem(_)))
        .unwrap();
    counts.sources += 1;
    counts.locked += usize::from(mem.has_lock_prefix());
    counts.trailing += usize::from(offsets.has_immediate());
    codes.insert(mem.code() as u32);
    let next = BASE + rip_len as u64;
    let label = Label(1);
    for (base, target) in [
        (BASE, next - (1 << 31)),
        (BASE, next + (1 << 31) - 1),
        (BASE, next - (1 << 31) - 1),
        (BASE, next + (1 << 31)),
        (BASE, 0),
        (BASE, u32::MAX as u64),
        (BASE, 1 << 32),
        (u64::MAX - 0xfff, 0x800),
        (0x1000, u64::MAX - 0x7ff),
    ] {
        let block = Block {
            base,
            statements: &[Statement::Reference(v, operand, label)],
        };
        let end = base + rip_len as u64;
        let options = Options {
            branches: BranchPolicy::Relax,
            symbols: &[Symbol {
                label,
                address: target,
            }],
        };
        let mut map = [Mapping::default()];
        let mut out = [0xcc; 16];
        let result = assemble_with(&[block], &mut map, &mut out, options);
        // Bind a new u64 target, even on sources that used EIP. iced
        // represents EIP-relative targets as u32 until switched to RIP.
        mem.set_memory_base(Register::RIP);
        mem.set_memory_displacement64(target);
        let reference = BlockEncoder::encode(
            64,
            InstructionBlock::new(&[mem], base),
            BlockEncoderOptions::RETURN_CONSTANT_OFFSETS,
        );
        let fits = i32::try_from(target.wrapping_sub(end) as i64).is_ok();
        if !fits && target > u32::MAX as u64 {
            assert!(reference.is_err());
            assert_eq!(result.unwrap_err().reason, Error::Range);
            assert_eq!(out, [0xcc; 16]);
            counts.range += 1;
            continue;
        }
        let bits = if fits {
            counts.rip += 1;
            64
        } else {
            counts.eip += 1;
            32
        };
        let n = result.unwrap_or_else(|e| panic!("{bytes:02x?} {target:#x} {mem:?} {v:?}: {e:?}"));
        let r = reference.unwrap();
        let data = &out[..n];
        assert_eq!(n, rip_len + usize::from(!fits));
        let got = Decoder::with_ip(64, data, base, DecoderOptions::NONE).decode();
        let expected = Decoder::with_ip(64, &r.code_buffer, base, DecoderOptions::NONE).decode();
        assert_eq!(
            got, expected,
            "{bytes:02x?} => {data:02x?} vs {:02x?}",
            r.code_buffer
        );
        assert_eq!(got.code(), mem.code());
        assert_eq!(got.ip_rel_memory_address(), target);
        assert_eq!(
            got.memory_base(),
            if fits { Register::RIP } else { Register::EIP }
        );
        assert_eq!(got.has_lock_prefix(), mem.has_lock_prefix());
        assert_eq!(got.len(), n);
        if r.code_buffer == data {
            counts.exact += 1;
        } else {
            // Different prefix order is acceptable only if the legacy
            // prefix multiset and all remaining bytes match exactly.
            let prefix = |s: &[u8]| {
                let mut v = s.to_vec();
                let k = s
                    .iter()
                    .take_while(|&&b| matches!(b, 0x66 | 0x67 | 0xf0 | 0xf3))
                    .count();
                v[..k].sort_unstable();
                v
            };
            assert_eq!(prefix(&r.code_buffer), prefix(data));
            counts.prefixes += 1;
        }
        let field = r.constant_offsets[0];
        let pos = field.displacement_offset();
        assert_eq!(field.displacement_size(), 4);
        let d = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let addr = (base + n as u64).wrapping_add_signed(i64::from(d));
        assert_eq!(if fits { addr } else { u64::from(addr as u32) }, target);
        let mut seen = 0;
        visit_layout(&[block], &map, data, |r| {
            if let Record::Fixup(f) = r {
                assert_eq!(
                    (f.kind, f.label, f.offset, f.len),
                    (FieldKind::Relative, Some(label), pos, 4)
                );
                assert_eq!((f.address_bits, f.target), (bits, target));
                seen += 1;
            }
        })
        .unwrap();
        assert_eq!(seen, 1);
    }
}

// Choose memory forms independently from the reference decoder. Keep
// register numbers, element widths, EVEX decorators and trailing bytes.
// Replace the full address, including any previous segment override.
fn vector_sources(root: &std::path::Path) -> BTreeSet<Vec<u8>> {
    let mut cases = BTreeSet::new();
    for file in ["DecoderTest64.txt", "DecoderTestMisc64.txt"] {
        let data = std::fs::read_to_string(root.join(file)).unwrap();
        for row in data
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let text = row.split_once(',').unwrap().0.replace(' ', "");
            let bytes: Vec<_> = (0..text.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&text[j..j + 2], 16).unwrap())
                .collect();
            let mut inst = Decoder::with_ip(64, &bytes, SOURCE, DecoderOptions::NONE).decode();
            if inst.is_invalid()
                || inst.is_vsib()
                || !(0..inst.op_count()).any(|n| inst.op_kind(n) == iced::OpKind::Memory)
                || !(0..inst.op_count()).any(|n| {
                    let r = inst.op_register(n);
                    r.is_vector_register() || r.is_mm() || r.is_k()
                })
            {
                continue;
            }
            inst.set_memory_index(Register::None);
            inst.set_memory_index_scale(1);
            inst.set_memory_displ_size(4);
            inst.set_memory_displacement64(SOURCE + 0x1000);
            inst.set_segment_prefix(Register::None);
            for base in [Register::RIP, Register::EIP] {
                inst.set_memory_base(base);
                let mut e = Encoder::new(64);
                e.encode(&inst, SOURCE)
                    .unwrap_or_else(|e| panic!("{row} {e:?}"));
                cases.insert(e.take_buffer());
            }
        }
    }
    cases
}

fn check_vectors(path: &std::path::Path) {
    let mut counts = Counts::default();
    let mut codes = BTreeSet::new();
    let mut families = std::collections::BTreeMap::new();
    let mut controls = [0usize; 3];
    for bytes in vector_sources(path) {
        let inst = Decoder::with_ip(64, &bytes, SOURCE, DecoderOptions::NONE).decode();
        assert!(inst.is_ip_rel_memory_operand());
        *families
            .entry(format!("{:?}", inst.encoding()))
            .or_insert(0usize) += 1;
        controls[0] += usize::from(inst.has_op_mask());
        controls[1] += usize::from(inst.zeroing_masking());
        controls[2] += usize::from(inst.is_broadcast());
        check(&bytes, &mut counts, &mut codes);
    }
    println!("{} vector code labels {counts:?}", codes.len());
    println!("{families:?} masks, zeroing, broadcast {controls:?}");
    assert_eq!(controls, [7028, 2594, 1762]);
    assert_eq!(
        families.into_iter().collect::<Vec<_>>(),
        [
            ("D3NOW".to_owned(), 48),
            ("EVEX".to_owned(), 11256),
            ("Legacy".to_owned(), 756),
            ("VEX".to_owned(), 1652),
            ("XOP".to_owned(), 150),
        ]
    );
    assert_eq!(codes.len(), 2796);
    assert_eq!(
        counts,
        Counts {
            sources: 13862,
            locked: 0,
            trailing: 2020,
            rip: 55448,
            eip: 27724,
            range: 41586,
            exact: 83172,
            prefixes: 0,
        }
    );
}

fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("path to iced Decoder fixtures");
    check_vectors(std::path::Path::new(&path));
    let mut counts = Counts::default();
    let mut codes = BTreeSet::new();
    for bytes in sources() {
        check(&bytes, &mut counts, &mut codes);
    }
    println!("{} iced code labels {counts:?}", codes.len());
    assert_eq!(codes.len(), 410);
    assert_eq!(
        counts,
        Counts {
            sources: 8004,
            locked: 1554,
            trailing: 752,
            rip: 32016,
            eip: 16008,
            range: 24012,
            exact: 47544,
            prefixes: 480,
        }
    );
}
