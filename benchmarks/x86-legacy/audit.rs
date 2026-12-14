//! Additional legacy and historical profile regressions. Inputs are never executed.
#[path = "../comparison/prefix_controls.rs"]
mod prefix_controls;
use current::{AMD_BRANCHES, CompactDecoder, STRICT_ENCODING};
use prior as original;
use varcha_core as old;
use varcha_core::{Error, Profile, Summary};
#[derive(Default, Debug)]
struct Stats {
    steps: usize,
    prefix_controls: u64,
    ok: usize,
    invalid: usize,
    short: usize,
    other: usize,
}
impl Stats {
    fn check(&mut self, d: &CompactDecoder, data: &[u8], last: bool, ip: u64) {
        self.steps += 1;
        let p = d.profile();
        let old = prior::decode_fields(p, data, ip, last);
        let mut scratch = [0; 15];
        let old = prefix_controls::expected(
            p,
            data,
            ip,
            last,
            old,
            &mut scratch,
            &mut self.prefix_controls,
        );
        let got = current::decode_fields(p, data, ip, last);
        macro_rules! eq {
            ($a:expr,$b:expr) => {
                assert_eq!($a, $b, "p={p:?}, bytes={data:02x?} last={last} ip={ip:#x}")
            };
        }
        let row = old
            .as_ref()
            .map(|(i, _)| Summary::from_instruction(i, 17))
            .map_err(|e| *e);
        let compact = d.decode(data, ip, last);
        eq!(d.summary_at(data, ip, 17, last), row);
        eq!(got.map(|(i, _)| i), old.map(|(i, _)| i));
        eq!(compact.map(|i| i.expand()), old.map(|(i, _)| i));
        match old {
            Ok((i, f)) => {
                self.ok += 1;
                let cb = compact.unwrap();
                let fields = cb.fields();
                eq!(fields, got.unwrap().1);
                eq!(cb.mnemonic(), i.mnemonic);
                eq!(cb.operands(), i.operands);
                eq!(
                    (
                        fields.prefixes.offset,
                        fields.prefixes.len,
                        fields.opcode.offset,
                        fields.opcode.len,
                        fields.modrm,
                        fields.sib
                    ),
                    (
                        f.prefixes.offset,
                        f.prefixes.len,
                        f.opcode.offset,
                        f.opcode.len,
                        f.modrm,
                        f.sib
                    )
                );
                eq!(
                    [fields.displacement, fields.immediate, fields.immediate2]
                        .map(|s| s.map(|r| (r.offset, r.len))),
                    [f.displacement, f.immediate, f.immediate2]
                        .map(|s| s.map(|r| (r.offset, r.len)))
                );
            }
            Err(Error::NeedMore(_) | Error::Truncated) => self.short += 1,
            Err(Error::Invalid) => self.invalid += 1,
            _ => self.other += 1,
        }
    }
    fn probe(&mut self, d: &CompactDecoder, pre: &[u8], op: &[u8], all: bool) {
        let mut data = [0; 24];
        let head = pre.len();
        let n = head + op.len();
        data[..head].copy_from_slice(pre);
        data[head..n].copy_from_slice(op);
        for (i, b) in data[n..].iter_mut().enumerate() {
            *b = [0x25, 0x80, 0xff, 0xff, 0x7f, 0x0f, 0xba, 0xc0][i % 8];
        }
        let seed = self.steps / 2;
        let ip = [
            0xfffe,
            0xffff_fffe,
            u64::MAX - 2,
            0x1234_5678_89ab_cdef,
            0,
            1,
        ][seed % 6];
        self.check(d, &data, true, ip);
        if all {
            for cut in head..=15 {
                self.check(d, &data[..cut], false, ip);
                self.check(d, &data[..cut], true, ip);
            }
        } else {
            self.check(d, &data[..head + seed % 9], false, ip);
        }
    }
}
fn prefixes() -> Vec<Vec<u8>> {
    let mut list = vec![vec![]];
    let group = [0x66, 0x67, 0x2e, 0x3e, 0x64, 0x65, 0xf0, 0xf2, 0xf3];
    for a in group {
        list.push(vec![a]);
        for b in group {
            list.push(vec![a, b]);
            for c in group {
                list.push(vec![a, b, c]);
            }
        }
    }
    list
}
fn decoder(mode: u32, opts: u64) -> CompactDecoder {
    let p = Profile {
        mode,
        ..current::DEFAULT
    };
    let options = (p.options & !(STRICT_ENCODING | AMD_BRANCHES)) | opts;
    CompactDecoder::new(p.with_options(options)).unwrap()
}
#[cfg(paired_legacy)]
fn floating() -> Stats {
    let mut stats = Stats::default();
    for mode in [16, 32] {
        let p = Profile {
            mode,
            ..current::DEFAULT
        };
        for profile in [
            p,
            p.with_options(p.options | STRICT_ENCODING),
            p.with_options(p.options | current::NO_X87),
            p.with_options(p.options | current::NO_CMOV | current::NO_SSE3),
            p.with_extensions_hi(p.extensions_hi | current::OLD_FPU),
        ] {
            let d = CompactDecoder::new(profile).unwrap();
            for prefix in [
                &[][..],
                &[0x66],
                &[0x67],
                &[0x66, 0x67],
                &[0x67, 0x66],
                &[0x26, 0x67],
                &[0x66, 0x36, 0x67],
                &[0x2e, 0x3e, 0x64],
                &[0xf0],
                &[0xf3],
                &[0xf2, 0x66],
                &[0x67, 0x67, 0x66, 0x66],
            ] {
                for op in 0xd8..=0xdf {
                    for mr in 0..=u8::MAX {
                        // Both finality choices at every cut on the
                        // primary profile. Probe base-5 and normal SIB.
                        stats.probe(&d, prefix, &[op, mr], profile == p);
                        if mr & 0xc7 == 4 {
                            stats.probe(&d, prefix, &[op, mr, 0x22], false);
                        }
                    }
                }
            }
        }
    }
    stats
}

fn main() {
    let mut bit = Stats::default();
    let mut ip = Stats::default();
    let mut lock = Stats::default();
    let mut align = Stats::default();
    let mut early = Stats::default();
    let pref = prefixes();
    for mode in [16, 32, 64] {
        for opts in [
            0,
            STRICT_ENCODING,
            AMD_BRANCHES,
            STRICT_ENCODING | AMD_BRANCHES,
        ] {
            let d = decoder(mode, opts);
            for pre in &pref {
                for op in [
                    0x70, 0x75, 0x7f, 0xeb, 0xe8, 0xe9, 0xc2, 0xc3, 0xe0, 0xe2, 0xe3,
                ] {
                    ip.probe(&d, pre, &[op], false);
                }
                for cc in 0x80..=0x8f {
                    ip.probe(&d, pre, &[0x0f, cc], false);
                }
                for mr in [0x15, 0x20, 0xd0, 0xe0] {
                    ip.probe(&d, pre, &[0xff, mr], false);
                }
                if opts & AMD_BRANCHES != 0 {
                    continue;
                }
                bit.probe(&d, pre, &[0x0f, 0x0b], true);
                for mr in 0..=u8::MAX {
                    bit.probe(&d, pre, &[0x0f, 0xba, mr], false);
                }
                for pair in [
                    [0x82, 0x04],
                    [0x82, 0xc0],
                    [0x63, 0xc0],
                    [0xc7, 0xf8],
                    [0x8d, 0xc0],
                    [0x00, 0x06],
                    [0x01, 0x24],
                    [0x03, 0x04],
                    [0x29, 0x44],
                    [0x81, 0x84],
                    [0x83, 0x3c],
                    [0x87, 0x85],
                    [0x89, 0x35],
                    [0xff, 0x76],
                    [0xfe, 0xc0],
                    [0xf6, 0x21],
                    [0xf7, 0x1d],
                    [0x41, 0x00],
                    [0x40, 0x01],
                    [0x48, 0x04],
                ] {
                    lock.probe(&d, pre, &pair, false);
                }
                for op in [0x0f, 0x1f, 0x44, 0x95, 0xab, 0xaf, 0xb3, 0xb6, 0xbb, 0xc8] {
                    for mr in [0x04, 0xc1] {
                        lock.probe(&d, pre, &[0x0f, op, mr], false);
                    }
                }
            }
            if mode == 64 {
                for rex in 0x40..=0x4f {
                    for mr in 0..=u8::MAX {
                        for start in [
                            &[][..],
                            &[0xf0],
                            &[0x66],
                            &[0xf0, 0x66],
                            &[0x67],
                            &[0x66, 0xf2],
                        ] {
                            let mut bytes = start.to_vec();
                            bytes.push(rex);
                            bit.probe(&d, &bytes, &[0x0f, 0xba, mr], false);
                            bit.probe(&d, &bytes, &[0x0f, 0x0b, mr], false);
                        }
                    }
                }
            }
            if opts & AMD_BRANCHES == 0 {
                for n in 0..=15 {
                    for tail in [
                        &[][..],
                        &[0x2e],
                        &[0x3e],
                        &[0x67],
                        &[0xf0],
                        &[0xf2],
                        &[0xf3],
                    ] {
                        let mut bytes = vec![0x66; n];
                        bytes.extend_from_slice(tail);
                        for mr in [0, 4, 5, 6, 0x08, 0x20, 0x38, 0x44, 0x84, 0x85, 0xc0, 0xff] {
                            for ext in [0, current::FORCE_RESERVED_NOP] {
                                let q = d.profile();
                                let alt = CompactDecoder::new(
                                    q.with_extensions_hi(q.extensions_hi | ext),
                                )
                                .unwrap();
                                align.probe(&alt, &bytes, &[0x0f, 0x1f, mr], true);
                            }
                        }
                    }
                }
            }
        }
    }
    for flags in [
        current::EARLY_16,
        current::POP_CS,
        current::EARLY_SEGMENT,
        current::EARLY_JCC,
        current::EARLY_RET,
        current::EARLY_MOV_IMM,
        current::EARLY_LOCK,
        current::EARLY_PUSH,
    ] {
        for option in [0, STRICT_ENCODING] {
            for ext in [0, current::P5_REP] {
                let p = decoder(16, option).profile();
                let d = CompactDecoder::new(
                    p.with_extensions_2(p.extensions_2 | flags)
                        .with_extensions_hi(p.extensions_hi | ext),
                )
                .unwrap();
                for pre in [
                    &[][..],
                    &[0xf2],
                    &[0xf3],
                    &[0xf0],
                    &[0xf1],
                    &[0xf3, 0xf2],
                    &[0xf2, 0xf3],
                    &[0x66, 0xf2],
                    &[0xf3, 0x67],
                    &[0x64, 0xf2],
                    &[0xf0, 0xf3],
                    &[0xf1, 0xf2],
                ] {
                    for op in (0x60..=0x6f).chain([
                        0x0f, 0x8c, 0x8e, 0xc0, 0xc1, 0xc8, 0xc9, 0xc6, 0xc7, 0xe0, 0xe1, 0xf1,
                        0xff,
                    ]) {
                        for mr in [0x00, 0x0b, 0x06, 0x38, 0x80, 0xba, 0xc0, 0xe8, 0xf8, 0xff] {
                            early.probe(&d, pre, &[op, mr], false);
                        }
                    }
                }
            }
        }
    }
    println!(
        "UD2 & 0F BA: {bit:?}\nbranches: {ip:?}\nLOCK, HLE and selectors: {lock:?}\nalignment: {align:?}\nearly: {early:?}"
    );
    let total = bit.steps + ip.steps + lock.steps + align.steps + early.steps;
    #[cfg(paired_legacy)]
    let total = {
        let f = floating();
        println!("x87 escapes: {f:?}");
        total + f.steps
    };
    println!("total={total} mismatches=0");
}
