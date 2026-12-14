//! Numbered system registers. Index bits are taken from the selector only.
//! A bank selected by a separate control register is a runtime property.

// Keep the name storage static for the borrowed Rust and C APIs. Format only
// the register number, always in decimal, between two constant ASCII strings.
struct Names<const N: usize>([[u8; 24]; N]);

impl<const N: usize> Names<N> {
    const fn new(prefix: &str, suffix: &str) -> Self {
        assert!(N <= 100 && prefix.len() + 2 + suffix.len() <= 24);
        let mut names = [[0; 24]; N];
        let mut n = 0;
        while n < N {
            let row = &mut names[n];
            let mut j = 0;
            while j < prefix.len() {
                row[j] = prefix.as_bytes()[j];
                j += 1;
            }
            if n >= 10 {
                row[j] = b'0' + (n / 10) as u8;
                j += 1;
            }
            row[j] = b'0' + (n % 10) as u8;
            let mut k = 0;
            while k < suffix.len() {
                row[j + 1 + k] = suffix.as_bytes()[k];
                k += 1;
            }
            n += 1;
        }
        Self(names)
    }
    fn at(&'static self, n: u16) -> Option<&'static str> {
        let bytes = self.0.get(n as usize)?;
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        core::str::from_utf8(&bytes[..len]).ok()
    }
}

pub(super) fn name(id: u16, read: bool) -> Option<&'static str> {
    let crm = id >> 3 & 15;
    let op2 = id & 7;
    let lo = id & 15;
    match id {
        0x8000..=0x807f => match op2 {
            4 => const { &Names::<16>::new("dbgbvr", "_el1") }.at(crm),
            5 => const { &Names::<16>::new("dbgbcr", "_el1") }.at(crm),
            6 => const { &Names::<16>::new("dbgwvr", "_el1") }.at(crm),
            7 => const { &Names::<16>::new("dbgwcr", "_el1") }.at(crm),
            _ => None,
        },
        0x84e8..=0x84e9 if read => const { &Names::<2>::new("spmcgcr", "_el1") }.at(id & 1),
        0x8740..=0x875e if read => const { &Names::<31>::new("pmevcntsvr", "_el1") }.at(id & 31),
        0x8800..=0x89ff => trace(id, crm, op2),
        0x8c00..=0x8c7f if read => {
            let n = crm | ((op2 & 4) << 2);
            match op2 & 3 {
                0 => const { &Names::<32>::new("brbinf", "_el1") }.at(n),
                1 => const { &Names::<32>::new("brbsrc", "_el1") }.at(n),
                2 => const { &Names::<32>::new("brbtgt", "_el1") }.at(n),
                _ => None,
            }
        }
        0x9f00..=0x9f0f => const { &Names::<16>::new("spmevcntr", "_el0") }.at(lo),
        0x9f10..=0x9f1f => const { &Names::<16>::new("spmevtyper", "_el0") }.at(lo),
        0x9f20..=0x9f2f => const { &Names::<16>::new("spmevfiltr", "_el0") }.at(lo),
        0x9f30..=0x9f3f => const { &Names::<16>::new("spmevfilt2r", "_el0") }.at(lo),

        0xc190..=0xc19f => const { &Names::<16>::new("fgdtp", "_el1") }.at(lo),
        0xc1a0..=0xc1af => const { &Names::<16>::new("fgdtu", "_el1") }.at(lo),
        0xc1b0..=0xc1bf => const { &Names::<16>::new("afgdtp", "_el1") }.at(lo),
        0xc1c0..=0xc1cf => const { &Names::<16>::new("afgdtu", "_el1") }.at(lo),
        0xe190..=0xe19f => const { &Names::<16>::new("fgdtp", "_el2") }.at(lo),
        0xe1a0..=0xe1af => const { &Names::<16>::new("fgdtu", "_el2") }.at(lo),
        0xe1b0..=0xe1bf => const { &Names::<16>::new("afgdtp", "_el2") }.at(lo),
        0xe1c0..=0xe1cf => const { &Names::<16>::new("afgdtu", "_el2") }.at(lo),
        0xe990..=0xe99f => const { &Names::<16>::new("fgdtp", "_el12") }.at(lo),
        0xe9a0..=0xe9af => const { &Names::<16>::new("fgdtu", "_el12") }.at(lo),
        0xe9b0..=0xe9bf => const { &Names::<16>::new("afgdtp", "_el12") }.at(lo),
        0xe9c0..=0xe9cf => const { &Names::<16>::new("afgdtu", "_el12") }.at(lo),
        0xf190..=0xf19f => const { &Names::<16>::new("fgdtp", "_el3") }.at(lo),
        0xf1b0..=0xf1bf => const { &Names::<16>::new("afgdtp", "_el3") }.at(lo),

        0xc644..=0xc647 => const { &Names::<4>::new("icc_ap0r", "_el1") }.at(id & 3),
        0xc648..=0xc64b => const { &Names::<4>::new("icc_ap1r", "_el1") }.at(id & 3),
        0xc650..=0xc651 if read => const { &Names::<2>::new("icc_ppi_hmr", "_el1") }.at(id & 1),
        0xc656..=0xc657 => const { &Names::<2>::new("icc_ppi_enabler", "_el1") }.at(id & 1),
        0xc668..=0xc669 => const { &Names::<2>::new("icc_ppi_cactiver", "_el1") }.at(id & 1),
        0xc66a..=0xc66b => const { &Names::<2>::new("icc_ppi_sactiver", "_el1") }.at(id & 1),
        0xc66c..=0xc66d => const { &Names::<2>::new("icc_ppi_cpendr", "_el1") }.at(id & 1),
        0xc66e..=0xc66f => const { &Names::<2>::new("icc_ppi_spendr", "_el1") }.at(id & 1),
        0xc670..=0xc67f => const { &Names::<16>::new("icc_ppi_priorityr", "_el1") }.at(lo),
        0xe638..=0xe639 => const { &Names::<2>::new("ich_ppi_hvir", "_el2") }.at(id & 1),
        0xe640..=0xe643 => const { &Names::<4>::new("ich_ap0r", "_el2") }.at(id & 3),
        0xe648..=0xe64b => const { &Names::<4>::new("ich_ap1r", "_el2") }.at(id & 3),
        0xe650..=0xe651 => const { &Names::<2>::new("ich_ppi_dvir", "_el2") }.at(id & 1),
        0xe652..=0xe653 => const { &Names::<2>::new("ich_ppi_enabler", "_el2") }.at(id & 1),
        0xe654..=0xe655 => const { &Names::<2>::new("ich_ppi_pendr", "_el2") }.at(id & 1),
        0xe656..=0xe657 => const { &Names::<2>::new("ich_ppi_activer", "_el2") }.at(id & 1),
        0xe660..=0xe66f => const { &Names::<16>::new("ich_lr", "_el2") }.at(lo),
        0xe670..=0xe67f => const { &Names::<16>::new("ich_ppi_priorityr", "_el2") }.at(lo),
        0xf644..=0xf647 => const { &Names::<4>::new("icc_ppi_domainr", "_el3") }.at(id & 3),

        0xdea0..=0xdea3 => const { &Names::<4>::new("amevcntr0", "_el0") }.at(lo),
        0xdee0..=0xdeef => const { &Names::<16>::new("amevcntr1", "_el0") }.at(lo),
        0xdeb0..=0xdeb3 if read => const { &Names::<4>::new("amevtyper0", "_el0") }.at(lo),
        0xdef0..=0xdeff => const { &Names::<16>::new("amevtyper1", "_el0") }.at(lo),
        0xdf40..=0xdf5e => const { &Names::<31>::new("pmevcntr", "_el0") }.at(id & 31),
        0xdf60..=0xdf7e => const { &Names::<31>::new("pmevtyper", "_el0") }.at(id & 31),
        0xe140..=0xe143 => const { &Names::<4>::new("vtlbid", "_el2") }.at(id & 3),
        0xe148..=0xe14b => const { &Names::<4>::new("vtlbidos", "_el2") }.at(id & 3),
        0xe6c0..=0xe6cf => const { &Names::<16>::new("amevcntvoff0", "_el2") }.at(lo),
        0xe6d0..=0xe6df => const { &Names::<16>::new("amevcntvoff1", "_el2") }.at(lo),
        _ => None,
    }
}

fn trace(id: u16, m: u16, op2: u16) -> Option<&'static str> {
    let idx = m & 3;
    let half = m / 2;
    match (id >> 7 & 15, op2, m) {
        (0, 4, 0..=2) => const { &Names::<3>::new("trcseqevr", "") }.at(m),
        (0, 4, 8..=11) => const { &Names::<4>::new("trcextinselr", "") }.at(idx),
        (0, 5, 0..=3) => const { &Names::<4>::new("trccntrldvr", "") }.at(idx),
        (0, 5, 4..=7) => const { &Names::<4>::new("trccntctlr", "") }.at(idx),
        (0, 5, 8..=11) => const { &Names::<4>::new("trccntvr", "") }.at(idx),
        (0, 7, 1..=7) => const { &Names::<8>::new("trcimspec", "") }.at(m),
        (1, 0..=1, _) if m > 1 || op2 == 1 => {
            const { &Names::<32>::new("trcrsctlr", "") }.at(m + 16 * op2)
        }
        (1, 2, 0..=7) => const { &Names::<8>::new("trcssccr", "") }.at(m),
        (1, 2, _) => const { &Names::<8>::new("trcsscsr", "") }.at(m - 8),
        (1, 3, 0..=7) => const { &Names::<8>::new("trcsspcicr", "") }.at(m),
        (2, 0..=1, _) if m & 1 == 0 => {
            const { &Names::<16>::new("trcacvr", "") }.at(half + 8 * op2)
        }
        (2, 2..=3, _) if m & 1 == 0 => {
            const { &Names::<16>::new("trcacatr", "") }.at(half + 8 * (op2 & 1))
        }
        (3, 0, _) if m & 1 == 0 => const { &Names::<8>::new("trccidcvr", "") }.at(half),
        (3, 1, _) if m & 1 == 0 => const { &Names::<8>::new("trcvmidcvr", "") }.at(half),
        _ => None,
    }
}
