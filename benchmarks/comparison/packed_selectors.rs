//! AMD64 packed selector projections. The hand-checked anchors are independent
//! of the two readers. The surrounding matrix checks preservation of behavior.
#[cfg(not(all(compare_compact, compare_avx10, compare_operands_into)))]
compile_error!(
    "packed_selectors requires compare_compact, compare_avx10 and compare_operands_into"
);
use super::{Counts, Site, hex, old, original};
use old::{Memory, Operand, Profile};
use original::{Register as R, *};

// Keep AVX10 separate so missing AVX-512 feature gates stay observable.
fn profiles() -> [Profile; 16] {
    let bare = Profile::new(old::Target::X86, 64);
    let bases = [
        DEFAULT,
        bare,
        bare.with_options(AVX),
        bare.with_options(AVX2),
        bare.with_options(AVX512F),
        bare.with_options(AVX512F | AVX512VL),
        bare.with_options(AVX512F | AVX512VL | AVX512BW | AVX512DQ),
        bare.with_extensions_hi(AVX10),
    ];
    std::array::from_fn(|n| {
        let p = bases[n / 2];
        p.with_options(p.options | if n & 1 == 0 { 0 } else { STRICT_ENCODING })
    })
}

const IP: u64 = u64::MAX - 4;

struct Matrix {
    rows: usize,
    counts: Counts,
    profiles: [Profile; 16],
}

impl Matrix {
    fn check(&mut self, data: &[u8], anchors: bool) {
        let site = Site {
            label: if anchors {
                "LLVM packed anchor"
            } else {
                "AMD64 packed selectors"
            },
            row: self.rows,
            mode: 64,
            bytes: data,
            ip: IP,
        };
        // One complete input at every profile. For every generated buffer
        // rotate the profile used for both finalities of every cut.
        for (k, p) in self.profiles.iter().copied().enumerate() {
            if anchors || k == self.rows % self.profiles.len() {
                for n in 0..=data.len() {
                    for last in [true, false] {
                        site.check_profile(&mut self.counts, p, n, last);
                    }
                }
            } else {
                site.check_profile(&mut self.counts, p, data.len(), true);
            }
        }
        self.rows += 1;
    }

    fn operands(&mut self, prefix: &[u8], op: u8) {
        // Register, disp8 with SIB, RIP-relative, disp32 with SIB and
        // base-less SIB. A trailing immediate can follow any address.
        for (mr, sib) in [
            (0xf9, 0x81),
            (0x4c, 0x9a),
            (0x0d, 0x10),
            (0x84, 0xef),
            (0x04, 0x25),
        ] {
            let mut data = [0xcc; 16];
            let at = prefix.len();
            data[..at].copy_from_slice(prefix);
            data[at..at + 8].copy_from_slice(&[op, mr, sib, 0x80, 0x7f, 0x00, 0x81, 0x55]);
            self.check(&data, false);
        }
    }

    // LLVM MC 21.1.0, x86_64, Intel syntax. Check manual expectations on
    // the archive before trusting it to compare direct and delayed reads.
    fn anchors(&mut self) {
        let x = |n| R::xmm(n).unwrap().operand();
        let y = |n| R::ymm(n).unwrap().operand();
        let z = |n| R::zmm(n).unwrap().operand();
        let g = |n, width| R::gpr(n, width).unwrap().operand();
        let sib = |width, displacement| {
            Operand::Mem(Memory {
                base: R::gpr(10, 64).unwrap().id(),
                index: R::gpr(11, 64).unwrap().id(),
                scale: 4,
                width,
                displacement,
                target: None,
            })
        };
        let rip = Operand::Mem(Memory {
            width: 64,
            scale: 1,
            displacement: 16,
            target: Some(IP.wrapping_add(9 + 16)),
            ..Memory::default()
        });
        let mut anchor = |s, name, ops: &[Operand<'_>], mods, required| {
            let raw = hex(s);
            for p in self.profiles {
                let (i, fields) = original::decode_fields(p, &raw, IP, true).unwrap();
                assert_eq!((i.mnemonic, i.bytes), (name, raw.as_slice()), "{s} {p:?}");
                assert_eq!(i.operands(), ops, "{s} {p:?}");
                assert_eq!(i.modifiers, mods, "{s} {p:?}");
                let offset = match raw[0] {
                    0x62 => 4,
                    0xc4 | 0x66 => 3,
                    0xc5 => 2,
                    _ => unreachable!(),
                };
                let mut expected = Fields {
                    prefixes: Span {
                        offset: 0,
                        len: offset - u8::from(raw[0] == 0x66),
                    },
                    opcode: Span { offset, len: 1 },
                    modrm: (!ops.is_empty()).then_some(offset + 1),
                    ..Fields::default()
                };
                // Each anchor has at most one trailing field, either a
                // disp8 byte, a RIP-relative disp32 or an immediate.
                match ops.last() {
                    Some(Operand::Mem(m)) => {
                        let len = if m.target.is_some() { 4 } else { 1 };
                        expected.sib = (len == 1).then_some(offset + 2);
                        expected.displacement = Some(Span {
                            offset: raw.len() as u8 - len,
                            len,
                        });
                    }
                    Some(Operand::Imm(_)) => {
                        expected.immediate = Some(Span {
                            offset: offset + 2,
                            len: 1,
                        })
                    }
                    _ => {}
                }
                assert_eq!(fields, expected, "{s} {p:?}");
                let options = p.options | if p.options & AVX2 != 0 { AVX } else { 0 };
                let expected = options & required == required
                    || raw[0] == 0x62 && p.extensions_hi & AVX10 != 0;
                assert_eq!(i.available, expected, "{s} {p:?}");
            }
            self.check(&raw, true);
        };
        anchor(
            "c4027d184c9a80",
            "vbroadcastss",
            &[y(9), sib(32, -128)],
            0,
            AVX,
        );
        anchor("c4427d18cc", "vbroadcastss", &[y(9), x(12)], 0, AVX2);
        anchor("c4427d19cc", "vbroadcastsd", &[y(9), x(12)], 0, AVX2);
        anchor("c4627d190d10000000", "vbroadcastsd", &[y(9), rip], 0, AVX);
        let k5z = EVEX | (5 << 16) | ZEROING;
        let dq = AVX512F | AVX512DQ;
        anchor("62827dcd19cd", "vbroadcastf32x2", &[z(17), x(29)], k5z, dq);
        anchor(
            "62827dcd194c9a80",
            "vbroadcastf32x2",
            &[z(17), sib(64, -1024)],
            k5z,
            dq,
        );
        anchor(
            "6282fdcd5a4c9a80",
            "vbroadcasti64x2",
            &[z(17), sib(128, -2048)],
            k5z,
            dq,
        );
        let k6 = EVEX | (6 << 16);
        anchor(
            "62827d2e786c9a7f",
            "vpbroadcastb",
            &[y(21), sib(8, 127)],
            k6,
            AVX512F | AVX512BW | AVX512VL,
        );
        anchor(
            "c44141c4d980",
            "vpinsrw",
            &[x(11), x(7), g(9, 32), Operand::Imm(0x80)],
            0,
            AVX,
        );
        anchor(
            "c4c11d73f981",
            "vpslldq",
            &[y(12), y(9), Operand::Imm(0x81)],
            0,
            AVX2,
        );
        anchor("c441f96ed3", "vmovq", &[x(10), g(11, 64)], 0, AVX);
        anchor("664d0f7ed3", "movq", &[g(11, 64), x(10)], 0, 0);
        let k3z = EVEX | (3 << 16) | ZEROING;
        anchor(
            "62815cb358cf",
            "vaddps",
            &[z(17), z(20), z(31)],
            k3z | (2 << 21),
            AVX512F,
        );
        anchor(
            "62815cd3584c9a80",
            "vaddps",
            &[z(17), z(20), sib(32, -512)],
            k3z | BROADCAST,
            AVX512F,
        );
        anchor(
            "62815cc6c6d781",
            "vshufps",
            &[z(18), z(20), z(31), Operand::Imm(0x81)],
            k6 | ZEROING,
            AVX512F,
        );
        anchor("c5f877", "vzeroupper", &[], 0, AVX);
        anchor("c5fc77", "vzeroall", &[], 0, AVX);
    }

    fn broadcasts(&mut self) {
        for op in [0x18, 0x19, 0x1a, 0x1b, 0x58, 0x59, 0x5a, 0x5b, 0x78, 0x79] {
            for pp in 0..4 {
                for w in [0, 0x80] {
                    // Inverted vvvv zero vs nonzero, W, L and extensions.
                    for bits in [0x78, 0x7c, 0x00, 0x04] {
                        for p0 in [0xe2, 0x02] {
                            self.operands(&[0xc4, p0, bits | w | pp], op);
                        }
                    }
                    // V' reserved, merge, zero, zero without mask, EVEX.b,
                    // a nonzero vvvv and reserved length included.
                    for ll in [0, 0x20, 0x40, 0x60] {
                        for p0 in [0xf2, 0x82, 0x02] {
                            for (vv, flags) in [
                                (0x7c, 0x08),
                                (0x7c, 0x00),
                                (0x7c, 0x0e),
                                (0x7c, 0x8d),
                                (0x7c, 0x88),
                                (0x7c, 0x18),
                                (0x04, 0x08),
                            ] {
                                self.operands(&[0x62, p0, vv | w | pp, ll | flags], op);
                            }
                        }
                    }
                }
            }
        }
    }

    fn supplemental(&mut self) {
        // GPR/vector transfers, group subopcodes, mandatory prefixes,
        // immediate tails and EVEX controls that must not become VEX.
        for op in [
            0x12, 0x16, 0x2a, 0x2c, 0x50, 0x6e, 0x70, 0x71, 0x72, 0x73, 0x77, 0x7e, 0xc4, 0xc5,
            0xd7,
        ] {
            for pp in 0..4 {
                let sel = [0, 0x66, 0xf3, 0xf2][usize::from(pp)];
                self.operands(&[sel, 0x0f][usize::from(sel == 0)..], op);
                self.operands(&[sel, 0x4f, 0x0f][usize::from(sel == 0)..], op);
                for bits in [0x78, 0x7c, 0x00, 0x04] {
                    self.operands(&[0xc5, bits | pp], op);
                    for w in [0, 0x80] {
                        self.operands(&[0xc4, 0x01, bits | w | pp], op);
                        let flags = if bits & 4 == 0 { 0x08 } else { 0xcd };
                        self.operands(&[0x62, 0x01, bits | w | pp | 4, flags], op);
                    }
                }
            }
        }
        // All combinations of masks, rounding, broadcasts, V' and length
        // on common map 0F paths including a trailing immediate.
        for p2 in 0..=255 {
            for op in [0x58, 0xc6] {
                self.operands(&[0x62, 0x81, 0x5c, p2], op);
            }
        }
    }
}

pub(super) fn run() {
    let mut m = Matrix {
        rows: 0,
        counts: Counts::default(),
        profiles: profiles(),
    };
    m.anchors();
    m.broadcasts();
    m.supplemental();
    assert_eq!(
        (m.rows, m.counts.cases, m.counts.strict),
        (45_977, 2_255_944, 1_127_972)
    );
    assert_eq!(m.counts.prefix_controls, 0);
    println!("Packed selectors {} buffers, {:?}", m.rows, m.counts);
}
