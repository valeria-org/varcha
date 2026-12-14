//! A comparison client that decodes bytes as data. No product dependency on iced.
use iced::{Decoder, Encoder, OpKind, Register as R};
use std::collections::{BTreeMap, BTreeSet};
use varcha::{Operand, Profile, x86::*};

fn reg(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.is_xmm() => Register::xmm(r.number() as u8).unwrap().id(),
        _ if r.is_ymm() => Register::ymm(r.number() as u8).unwrap().id(),
        _ => panic!("{r:?}"),
    }
}
#[derive(Default)]
struct Sweep {
    tested: usize,
    ok: usize,
    errors: usize,
    diffs: usize,
    canonical: usize,
    names: BTreeMap<u32, String>,
    ids: BTreeSet<u32>,
    wire: BTreeSet<(u8, u8, u8)>,
}
impl Sweep {
    fn case(&mut self, p: Profile, raw: &[u8]) {
        self.tested += 1;
        let mut dec = Decoder::new(p.mode, raw, 0);
        let reference = dec.decode();
        let result = decode_fields(p, raw, 0, true);
        if reference.is_invalid() != result.is_err() {
            if self.errors < 20 {
                eprintln!(
                    "{} {raw:02x?} iced={:?}, va={:?}",
                    p.mode,
                    reference.code(),
                    result.as_ref().map(|(i, _)| (i.mnemonic, i.code))
                );
            }
            self.errors += 1;
            return;
        }
        let Ok((i, fields)) = result else { return };
        self.ok += 1;
        let b = i.opcode_offset;
        self.wire
            .insert((raw[b - 2] & 31, raw[b], raw[b - 1] & 0x84));
        assert_eq!(i.bytes.len(), reference.len(), "{raw:02x?}");
        assert_eq!(
            i.operands().len(),
            reference.op_count() as usize,
            "{raw:02x?}"
        );
        assert!(is_xop(&i) && i.available);
        self.ids.insert(i.code);
        let got = self
            .names
            .entry(reference.mnemonic() as u32)
            .or_insert_with(|| format!("{:?}", reference.mnemonic()).to_ascii_lowercase());
        assert_eq!(i.mnemonic, got, "{raw:02x?}");
        for (k, arg) in i.operands().iter().enumerate() {
            let k = k as u32;
            match arg {
                Operand::Reg(id) => {
                    assert_eq!(reference.op_kind(k), OpKind::Register);
                    assert_eq!(
                        *id,
                        reg(reference.op_register(k)),
                        "mode{} {raw:02x?}",
                        p.mode
                    );
                }
                Operand::Mem(m) => {
                    assert_eq!(reference.op_kind(k), OpKind::Memory);
                    assert_eq!(
                        m.width,
                        reference.memory_size().size() as u16 * 8,
                        "{raw:02x?}"
                    );
                    assert_eq!(m.base, reg(reference.memory_base()), "{raw:02x?}");
                    assert_eq!(m.index, reg(reference.memory_index()), "{raw:02x?}");
                    if m.index != 0 {
                        assert_eq!(m.scale, reference.memory_index_scale() as u8);
                    }
                    if reference.is_ip_rel_memory_operand() {
                        assert_eq!(
                            m.target,
                            Some(reference.ip_rel_memory_address()),
                            "{raw:02x?}"
                        );
                    } else {
                        let mask = u64::MAX >> (64 - address_bits(i.profile, i.modifiers));
                        assert_eq!(
                            m.displacement as u64 & mask,
                            reference.memory_displacement64() & mask,
                            "{raw:02x?}"
                        );
                    }
                }
                Operand::Imm(v) => assert_eq!(*v, reference.immediate(k), "{raw:02x?}"),
                _ => panic!("{i:?}"),
            }
        }
        let off = dec.get_constant_offsets(&reference);
        let disp = fields.displacement.unwrap_or_default();
        assert_eq!(
            (disp.offset as usize, disp.len as usize),
            (off.displacement_offset(), off.displacement_size()),
            "{raw:02x?}"
        );
        if fields
            .immediate
            .map(|s| (s.offset as usize, s.len as usize))
            .unwrap_or_default()
            != (off.immediate_offset(), off.immediate_size())
        {
            assert!(
                i.operands().len() == 4
                    && i.operands().iter().all(|a| !matches!(a, Operand::Imm(_)))
                    && fields.immediate.is_some()
                    && off.immediate_size() == 0
            );
            self.diffs += 1;
        }
        let mut dst = [0u8; 15];
        let n = encode(&i, 0, &mut dst).unwrap_or_else(|e| panic!("{e:?} {raw:02x?}"));
        let j = decode_fields(p, &dst[..n], 0, true).unwrap().0;
        assert_eq!(i.operands(), j.operands(), "{raw:02x?}");
        assert_eq!(i.code, j.code, "{raw:02x?}");
        assert_eq!(i.effects, j.effects, "{raw:02x?}");
        {
            let mut enc = Encoder::new(p.mode);
            enc.encode(&reference, 0).unwrap();
            let canonical = enc.take_buffer();
            if canonical != dst[..n] {
                if self.canonical < 6 {
                    eprintln!(
                        "canonical {} {raw:02x?} iced {canonical:02x?} va {:02x?}",
                        p.mode,
                        &dst[..n]
                    );
                }
                self.canonical += 1;
            }
        }
    }
}
fn main() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT }.with_options(ALL_FEATURES | STRICT_ENCODING);
        let mut s = Sweep::default();
        for map in 8..=10 {
            for op in 0..=255 {
                for pay in 0..=255 {
                    for group in 0..8 {
                        for base in [0x00, 0xc0] {
                            s.case(
                                p,
                                &[
                                    0x8f,
                                    0xe0 | map,
                                    pay,
                                    op,
                                    base | group << 3 | 3,
                                    0x97,
                                    0x05,
                                    0x06,
                                    0x81,
                                    1,
                                    1,
                                    1,
                                    1,
                                    1,
                                    1,
                                ],
                            )
                        }
                    }
                }
            }
        }
        for (map, op, wl) in s.wire.clone() {
            for rxb in 0..8 {
                for v in [0, 1, 8, 15] {
                    for m in 0..=255 {
                        s.case(
                            p,
                            &[
                                0x8f,
                                (rxb << 5) | map,
                                wl | (v << 3),
                                op,
                                m,
                                0x97,
                                5,
                                6,
                                0x81,
                                1,
                                1,
                                1,
                                1,
                                1,
                                1,
                            ],
                        );
                    }
                    for prefix in [0x66, 0x67, 0x64, 0xf2, 0xf3, 0xf0] {
                        for m in [0xc9, 0x09, 0x12, 0x05] {
                            s.case(
                                p,
                                &[
                                    prefix,
                                    0x8f,
                                    (rxb << 5) | map,
                                    wl | (v << 3),
                                    op,
                                    m,
                                    0x97,
                                    5,
                                    6,
                                    0x81,
                                    1,
                                    1,
                                    1,
                                    1,
                                    1,
                                ],
                            )
                        }
                    }
                }
            }
        }
        println!(
            "{mode}: {} tested {} accepted {} ids {} validity differences {} /is4 span differences {} canonical differences",
            s.tested,
            s.ok,
            s.ids.len(),
            s.errors,
            s.diffs,
            s.canonical
        );
        assert_eq!(
            (s.tested, s.ok, s.ids.len()),
            (3_907_328, 517_204, if mode == 64 { 103 } else { 89 })
        );
        assert_eq!((s.errors, s.diffs, s.canonical), (0, 156_672, 0));
    }
}
