//! Differential parity tests across all locked `FORMS.psv` entries,
//! benchmark streams, and architectural alias triggers.

use core::mem::size_of;
use varcha_core::{Profile, State, Summary};
#[cfg(feature = "format")]
use varcha_core::{Syntax, printing::Printer};
use varcha_power::*;

#[test]
fn compact_decoder_size_bound() {
    assert_eq!(size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(size_of::<Inst>(), 32);
    assert!(
        size_of::<CompactDecoder>() <= 64,
        "CompactDecoder grew to {} bytes",
        size_of::<CompactDecoder>()
    );
}

fn check_parity(dec: &CompactDecoder, ip: u64, raw: &[u8]) {
    let p = dec.profile();
    let full = decode(p, raw, ip, State::default(), true);
    let scan = dec.scan(raw, ip, State::default(), 3, true);
    let read = dec.read(raw, ip, State::default(), true);
    let inst = dec.decode_inst(raw, ip, true);
    match full {
        Err(err) => {
            assert_eq!(
                scan,
                Err(err),
                "scan err mismatch {p:?} ip={ip:#x} {raw:02x?}"
            );
            assert_eq!(
                read,
                Err(err),
                "read err mismatch {p:?} ip={ip:#x} {raw:02x?}"
            );
            assert_eq!(
                inst,
                Err(err),
                "inst err mismatch {p:?} ip={ip:#x} {raw:02x?}"
            );
        }
        Ok((ref f, st)) => {
            let (s, st2) = scan.expect("scan ok");
            let (c, st3) = read.expect("read ok");
            let i = inst.expect("inst ok");
            assert_eq!(st2, st);
            assert_eq!(st3, st);
            assert_eq!(s, Summary::from_instruction(f, 3));
            assert_eq!(c.bytes(), f.bytes);
            assert_eq!(c.len(), f.bytes.len());
            assert_eq!(c.code(), f.code);
            assert_eq!(c.flow(), f.flow);
            assert_eq!(c.is_available(), f.available);
            assert_eq!(c.summary(3), s);
            assert_eq!(c.to_inst(), i);
            assert_eq!(c.expand(), *f);
            assert_eq!(Inst::from_instruction(f).unwrap(), i);
            assert_eq!(i.code(), f.code);
            assert_eq!(i.flow(), f.flow);
            assert_eq!(i.is_available(), f.available);
            assert_eq!(i.operand_count(), f.operands().len());
            assert_eq!(i.len(), f.bytes.len());
            assert_eq!(i.expand().bytes, &[]);
            #[cfg(feature = "format")]
            {
                let mut a = String::new();
                let mut b = String::new();
                let mut r = String::new();
                format(f, Syntax::Default, &mut a).unwrap();
                format_inst(&i, &mut b).unwrap();
                render(f, &mut Printer::plain(&mut r, Syntax::Default)).unwrap();
                assert_eq!(b, a, "format_inst vs format {p:?} {raw:02x?}");
                assert_eq!(a, r, "format vs render {p:?} {raw:02x?}");
            }
        }
    }
}

#[cfg(feature = "encode")]
fn example_bytes(p: Profile, domain: &str, code: u32) -> Option<(Vec<u8>, u64)> {
    let ip = 0x1000u64;
    let i = match domain {
        "classic" => classic::Op::from_code(code)?.example().ok()?,
        "alu" => integer::alu::Op::from_code(code)?.example().ok()?,
        "extended" => extended::Op::from_code(code)?.example().ok()?,
        "system" => system::Op::from_code(code)?.example().ok()?,
        "vle" => {
            if p.options & VLE == 0 {
                return None;
            }
            // Synthesize valid wire bytes for VLE form directly from code.
            let len = if code <= 0xffff && (code as u16) & 0x9000 != 0x1000 {
                2
            } else {
                4
            };
            let b = if len == 2 {
                (code as u16).to_be_bytes().to_vec()
            } else {
                let mut w = code;
                if w & 0xfc00_0000 == 0x1800_0000 && (w & 0x0f00) <= 0x0900 {
                    w |= (2 << 21) | (1 << 16);
                }
                w.to_be_bytes().to_vec()
            };
            return Some((b, ip));
        }
        "vmx128" => {
            if p.options & VMX128 == 0 {
                return None;
            }
            let b = if p.options & LITTLE_ENDIAN != 0 {
                code.to_le_bytes()
            } else {
                code.to_be_bytes()
            };
            return Some((b.to_vec(), ip));
        }
        "integer" | "fp" | "vector" | "mma" => {
            let mut raw = [0u8; 8];
            let le = p.options & LITTLE_ENDIAN != 0;
            let enc_word = |w: u32, dst: &mut [u8]| {
                dst.copy_from_slice(&if le { w.to_le_bytes() } else { w.to_be_bytes() });
            };
            match code >> 24 {
                0x04 => {
                    let op = (code >> 1) & 63;
                    let rel = code & 1;
                    let pfx = if code & 0x80 != 0 || matches!(op, 41 | 56 | 57 | 60 | 61) {
                        0x0400_0000u32 | (rel << 20)
                    } else {
                        0x0600_0000u32 | (rel << 20)
                    };
                    let sfx = (op << 26) | (2 << 21) | if rel != 0 { 0 } else { 1 << 16 };
                    enc_word(pfx, &mut raw[..4]);
                    enc_word(sfx, &mut raw[4..]);
                    return Some((raw.to_vec(), ip));
                }
                0x05 => {
                    let op = (code >> 1) & 63;
                    let sub = (code >> 8) & 3;
                    let sfx = (op << 26) | (sub << if op == 32 { 17 } else { 4 });
                    enc_word(0x0500_0000, &mut raw[..4]);
                    enc_word(sfx, &mut raw[4..]);
                    return Some((raw.to_vec(), ip));
                }
                0x07 => {
                    enc_word(0x0790_0000, &mut raw[..4]);
                    enc_word((59 << 26) | (code & 0x7f8) | 6, &mut raw[4..]);
                    return Some((raw.to_vec(), ip));
                }
                _ => {
                    let mut w = code;
                    // Populate safe non-zero register fields for update/pair/dq/reserved forms.
                    match w >> 26 {
                        31 => {
                            let xo = (w >> 1) & 1023;
                            if matches!(
                                xo,
                                53 | 55
                                    | 119
                                    | 181
                                    | 183
                                    | 247
                                    | 311
                                    | 373
                                    | 375
                                    | 439
                                    | 567
                                    | 631
                                    | 695
                                    | 759
                            ) {
                                w |= (2 << 21) | (1 << 16);
                            } else if matches!(xo, 182 | 276) {
                                w |= (2 << 21) | (1 << 16) | (3 << 11);
                            } else if matches!(xo, 791 | 919) {
                                w |= 2 << 21;
                            }
                        }
                        56 | 62 => {
                            w |= (2 << 21) | (1 << 16);
                        }
                        60 if (w >> 16) & 31 == 31 && (w & 0x7fe) == 0x2d0 => {
                            w |= 1 << 11;
                        }
                        _ => {}
                    }
                    enc_word(w, &mut raw[..4]);
                    return Some((raw[..4].to_vec(), ip));
                }
            }
        }
        _ => panic!("unknown domain {domain}"),
    };
    let mut raw = [0u8; 8];
    let len = encode(&i, i.ip, &mut raw).ok()?;
    if p.options & LITTLE_ENDIAN != 0 {
        if len == 4 {
            let w = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            raw[..4].copy_from_slice(&w.to_le_bytes());
        } else if len == 8 {
            let w0 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let w1 = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            raw[..4].copy_from_slice(&w0.to_le_bytes());
            raw[4..].copy_from_slice(&w1.to_le_bytes());
        }
    }
    Some((raw[..len].to_vec(), i.ip))
}

#[cfg(feature = "encode")]
#[test]
fn differential_all_locked_forms_be_and_le() {
    let lock = include_str!("../FORMS.psv");
    let profiles = [
        PPC32,
        PPC32.with_options(LITTLE_ENDIAN),
        PPC64,
        PPC64.with_options(LITTLE_ENDIAN),
        PPC64.with_options(VMX),
        PPC64.with_options(VSX),
        PPC64.with_options(POWER8),
        PPC64.with_options(POWER9),
        PPC64.with_options(POWER10),
        PPC64.with_options(POWER10 | LITTLE_ENDIAN),
        PPC32.with_options(VLE),
        XENON,
        PPC32.with_options(VMX128 | LITTLE_ENDIAN),
    ];
    let decoders: Vec<_> = profiles
        .iter()
        .map(|&p| CompactDecoder::new(p).unwrap())
        .collect();

    let mut checked = 0usize;
    for line in lock.lines().skip(1) {
        let mut cols = line.split('|');
        let domain = cols.next().unwrap();
        let code =
            u32::from_str_radix(cols.next().unwrap().strip_prefix("0x").unwrap(), 16).unwrap();
        let _mnemonic = cols.next().unwrap();
        checked += 1;
        for dec in &decoders {
            let p = dec.profile();
            if p.options & VLE != 0 && domain != "vle" {
                continue;
            }
            if p.options & VLE == 0 && domain == "vle" {
                continue;
            }
            if let Some((raw, ip)) = example_bytes(p, domain, code) {
                check_parity(dec, ip, &raw);
            }
        }
    }
    assert_eq!(checked, 1679);
}

#[test]
fn differential_alias_triggers_and_edge_cases() {
    let p_be = PPC64.with_options(POWER9);
    let p_le = PPC64.with_options(LITTLE_ENDIAN | POWER9 | POWER10);
    let d_be = CompactDecoder::new(p_be).unwrap();
    let d_le = CompactDecoder::new(p_le).unwrap();
    let words: &[u32] = &[
        // va == vb on vor / vnor / xxlor / xxlnor
        0x1022_1484, // vmr v1, v2
        0x1022_1c84, // vor v1, v2, v3
        0x1022_1504, // vnot v1, v2
        0x1022_1d04, // vnor v1, v2, v3
        0xf022_1490, // xxmr vs1, vs2
        0xf022_1c90, // xxlor vs1, vs2, vs3
        0xf022_1510, // xxlnot vs1, vs2
        0xf022_1d10, // xxlnor vs1, vs2, vs3
        // xxmr / xxlnot with extended VSR numbers (>= 32)
        0xf022_1497, // xxmr vs33, vs34
        0xf022_1493, // xxlor vs33, vs2, vs34 (xa != xb)
        0xf022_1517, // xxlnot vs33, vs34
        // ra == 0 on loads/stores/lxv/stxv/lxsd/stxsd/addi/addis/or/mr
        0xe860_0010, // ld r3, 16(0)
        0xf420_0010, // lxv vs1, 16(0)
        0xf420_0015, // stxv vs1, 16(0)
        0xf420_0018, // lxv vs33, 16(0)
        0xe420_0012, // lxsd v1, 16(0)
        0xe420_0013, // lxssp v1, 16(0)
        0xf420_0012, // stxsd v1, 16(0)
        0xf420_0013, // stxssp v1, 16(0)
        0x3860_fff0, // li r3, -16
        0x3c60_ffff, // lis r3, -1
        0x7c83_2378, // mr r3, r4
        // op 30: clrldi / clrldi. / rotldi / rotldi. / sldi / sldi. / rldicl / rldicr / rldic / rldimi / rldcl / rotld / rldcr
        0x7883_0020, // clrldi r3, r4, 0
        0x7883_0021, // clrldi. r3, r4, 0
        0x7883_0200, // clrldi r3, r4, 8
        0x7883_2000, // rotldi r3, r4, 4
        0x7883_2001, // rotldi. r3, r4, 4
        0x7883_2200, // rldicl r3, r4, 4, 8
        0x7883_07c4, // sldi r3, r4, 0
        0x7883_1744, // sldi r3, r4, 2
        0x7883_1745, // sldi. r3, r4, 2
        0x7883_1704, // rldicr r3, r4, 2, 60
        0x7883_1208, // rldic r3, r4, 2, 8
        0x7883_120c, // rldimi r3, r4, 2, 8
        0x7883_2810, // rotld r3, r4, r5
        0x7883_2811, // rotld. r3, r4, r5
        0x7883_2a10, // rldcl r3, r4, r5, 8
        0x7883_2a12, // rldcr r3, r4, r5, 8
        // SPR aliases and non-aliases
        0x7c61_02a6, // mfxer r3
        0x7c61_03a6, // mtxer r3
        0x7c68_02a6, // mflr r3
        0x7c68_03a6, // mtlr r3
        0x7c69_02a6, // mfctr r3
        0x7c69_03a6, // mtctr r3
        0x7c60_42a6, // mfvrsave r3 (256 = 0 | 8 << 5)
        0x7c60_43a6, // mtvrsave r3
        0x7c72_42a6, // mfhdsisr? (306 = 18 | 9 << 5) -> mfhdisr
        0x7c72_43a6, // mthdisr
        0x7c6c_42a6, // mftb / mfspr 268
        0x7c6c_43a6, // mtspr 268 (no alias)
        0x7c70_b2a6, // mfspr r3, 752 (sier2 no alias)
        0x7c70_b3a6, // mtsier2 r3 (752 write alias)
        0x7c68_02e6, // mftb r3, 268
        // sync aliases
        0x7c00_04ac, // sync
        0x7c20_04ac, // lwsync
        0x7c40_04ac, // ptesync
        0x7c80_04ac, // phwsync
        0x7ca0_04ac, // plwsync
        0x7c21_04ac, // stncisync
        0x7c02_04ac, // stcisync
        0x7c03_04ac, // stsync
        // FP operand order (fmul [t, a, c], fmadd [t, a, c, b])
        0xfc22_00f2, // fmul f1, f2, f3
        0xfc22_193a, // fmadd f1, f2, f4, f3
        0xec22_193a, // fmadds f1, f2, f4, f3
        0xfc22_1938, // fmsub f1, f2, f4, f3
        0xfc22_193c, // fnmsub f1, f2, f4, f3
        0xfc22_193e, // fnmadd f1, f2, f4, f3
        0xfc22_192e, // fsel f1, f2, f4, f3
        0xfc20_102c, // fsqrt f1, f2
        0xec20_102c, // fsqrts f1, f2
        0xfc20_1018, // frsp f1, f2
        0xfc20_169c, // fcfid f1, f2
        0xfc20_179c, // fcfidu f1, f2
        0xec20_169c, // fcfids f1, f2
        0xec20_179c, // fcfidus f1, f2
        0xfc20_165c, // fctid f1, f2
        0xfc20_165e, // fctidz f1, f2
        0xfc20_175c, // fctidu f1, f2
        0xfc20_175e, // fctiduz f1, f2
        0xfc20_101c, // fctiw f1, f2
        0xfc20_101e, // fctiwz f1, f2
        0xfc20_111c, // fctiwu f1, f2
        0xfc20_111e, // fctiwuz f1, f2
        0xfc20_1050, // fneg f1, f2
        0xfc20_1110, // fnabs f1, f2
        0xfc20_1210, // fabs f1, f2
        0xfc20_1090, // fmr f1, f2
        // cmp/cmpl & extswsli/sradi/srawi/mod*
        0x7d83_2000, // cmpw 3, r3, r4
        0x7da3_2000, // cmpd 3, r3, r4
        0x7d83_2040, // cmplw 3, r3, r4
        0x7da3_2040, // cmpld 3, r3, r4
        0x7c64_2e76, // sradi r4, r3, 37
        0x7c64_2e77, // sradi. r4, r3, 37
        0x7c64_2ef4, // extswsli r4, r3, 5
        0x7c64_2ef6, // extswsli r4, r3, 37
        0x7c64_2e70, // srawi r4, r3, 5
        0x7c64_2e71, // srawi. r4, r3, 5
        0x7c64_2a12, // modud r3, r4, r5
        0x7c64_2e12, // modsd r3, r4, r5
        0x7c64_2a16, // moduw r3, r4, r5
        0x7c64_2e16, // modsw r3, r4, r5
        // maddhd/maddhdu/maddld + vmaddfp/vnmsubfp/vsel/vspltish
        0x1064_29b0, // maddhd r3, r4, r5, r6
        0x1064_29b1, // maddhdu r3, r4, r5, r6
        0x1064_29b3, // maddld r3, r4, r5, r6
        0x1022_192e, // vmaddfp v1, v2, v4, v3
        0x1022_192f, // vnmsubfp v1, v2, v4, v3
        0x1022_192a, // vsel v1, v2, v3, v4
        0x102f_034c, // vspltish v1, 15
        0x1030_034c, // vspltish v1, -16
        // VSX xxsel / xxsldwi / xxpermdi / fused
        0xf022_1930, // xxsel vs1, vs2, vs3, vs4
        0xf022_1a10, // xxsldwi vs1, vs2, vs3, 2
        0xf022_1b50, // xxpermdi vs1, vs2, vs3, 3
        0xf022_1b4f, // xvmaddmdp vs1, vs2, vs3
        0xf022_1a0f, // xvmaddasp vs1, vs2, vs3
        0xf022_1a4f, // xvmaddmsp vs1, vs2, vs3
        0xf022_1908, // xsadddp etc.
        0xf022_1940, // xssubdp
        0xf022_1980, // xsmuldp
        0xf022_19c0, // xsdivdp
        // FP indexed loads/stores
        0x7c24_2c2e, // lfsx f1, r4, r5
        0x7c24_2c6e, // lfsux f1, r4, r5
        0x7c24_2cae, // lfdx f1, r4, r5
        0x7c24_2cee, // lfdux f1, r4, r5
        0x7c24_2d2e, // stfsx f1, r4, r5
        0x7c24_2d6e, // stfsux f1, r4, r5
        0x7c24_2dae, // stfdx f1, r4, r5
        0x7c24_2dee, // stfdux f1, r4, r5
        0x7c44_2e2e, // lfdpx f2, r4, r5
        0x7c24_2eae, // lfiwax f1, r4, r5
        0x7c24_2eee, // lfiwzx f1, r4, r5
        0x7c44_2f2e, // stfdpx f2, r4, r5
        0x7c24_2fae, // stfiwx f1, r4, r5
    ];
    for &w in words {
        check_parity(&d_be, 0x1000, &w.to_be_bytes());
        check_parity(&d_le, 0x1000, &w.to_le_bytes());
    }
    // Prefixed vector & pnop (valid + invalid payload) & relative/zero-base
    let prefixed: &[(u32, u32)] = &[
        (0x0400_0001, 0xa824_0010), // plxsd v1, 0x10010(r4), 0
        (0x0400_0001, 0xa820_0010), // plxsd v1, 0x10010(0), 0
        (0x0410_0001, 0xa820_0010), // plxsd v1, 0x11010(pc), 1
        (0x0400_0001, 0xb824_0010), // pstxsd v1, 0x10010(r4), 0
        (0x0400_0001, 0xac24_0010), // plxssp v1, 0x10010(r4), 0
        (0x0400_0001, 0xbc24_0010), // pstxssp v1, 0x10010(r4), 0
        (0x0400_0001, 0xc824_0010), // plxv vs1, 0x10010(r4), 0
        (0x0400_0001, 0xcc24_0010), // plxv vs33, 0x10010(r4), 0
        (0x0400_0001, 0xd824_0010), // pstxv vs1, 0x10010(r4), 0
        (0x0400_0001, 0xdc24_0010), // pstxv vs33, 0x10010(r4), 0
        (0x0410_0001, 0xcc20_0010), // plxv vs33, 0x11010(pc), 1
        (0x0400_0001, 0xe824_0010), // plxvp vs0, 0x10010(r4), 0
        (0x0400_0001, 0xf824_0010), // pstxvp vs0, 0x10010(r4), 0
        (0x0400_0001, 0xe844_0010), // plxvp vs2, 0x10010(r4), 0
        (0x0400_0001, 0xe864_0010), // plxvp vs34, 0x10010(r4), 0
        (0x0420_0001, 0xcc24_0010), // invalid prefix ty on vector 8LS
        (0x0420_0001, 0xe464_0010), // unsupported prefix ty on scalar
        (0x0700_0000, 0x0000_0000), // valid pnop
        (0x0700_0000, 0x4800_0000), // unavailable pnop (branch payload)
        (0x0700_0000, 0x4e80_0020), // unavailable pnop (blr payload)
        (0x0700_0000, 0x7c00_0124), // unavailable pnop (mtmsr L=0 payload)
        (0x0700_0000, 0x7c01_0124), // valid pnop (mtmsr L=1 payload)
        (0x0700_0000, 0x6000_0000), // valid pnop (nop payload)
        (0x0600_0000, 0x3860_0000), // paddi r3, 0, 0, 0
        (0x0600_0001, 0x3864_0020), // paddi r3, r4, 65568, 0
        (0x0610_0000, 0x3860_1000), // paddi r3, 0, 0x2000, 1
        (0x0610_0000, 0x3864_1000), // invalid paddi rel=1 ra!=0
    ];
    for &(pfx, sfx) in prefixed {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&pfx.to_le_bytes());
        b[4..].copy_from_slice(&sfx.to_le_bytes());
        check_parity(&d_le, 0x1000, &b);
    }
    // Check 4-byte VMX indexed with rc=1 returns Unsupported (not Invalid)
    for w in [0x7c22_18cfu32, 0x7c22_19cf, 0x7c22_180f] {
        check_parity(&d_be, 0x1000, &w.to_be_bytes());
    }
    // Check 32-bit mode and error paths
    let d32 = CompactDecoder::new(PPC32).unwrap();
    for w in [
        0x7c00_04acu32,
        0x7c00_00ac,
        0x7c20_00ac,
        0x3864_0010,
        0x2c23_0000,
    ] {
        check_parity(&d32, 0x1000, &w.to_be_bytes());
    }
    assert_eq!(
        d32.read(&[0; 4], 0x1_0000_0000, State::default(), true)
            .unwrap_err(),
        varcha_core::Error::Range
    );
    assert_eq!(
        d32.read(&[0; 4], 0x1002, State::default(), true)
            .unwrap_err(),
        varcha_core::Error::Alignment
    );
    assert_eq!(
        d32.read(&[0; 4], 0x1000, State { a: 1, b: 0 }, true)
            .unwrap_err(),
        varcha_core::Error::Context
    );
    assert_eq!(
        d32.read(&[0; 2], 0x1000, State::default(), true)
            .unwrap_err(),
        varcha_core::Error::Truncated
    );
    assert_eq!(
        d32.read(&[0; 2], 0x1000, State::default(), false)
            .unwrap_err(),
        varcha_core::Error::NeedMore(2)
    );
}
