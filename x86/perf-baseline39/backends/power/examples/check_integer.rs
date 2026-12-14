//! Compare the integer slice to Appendix E of Power ISA 3.1C.
//! The caller supplies extracted table text. No generated sources.
use std::collections::BTreeSet;
use varcha_core::{Error, State};
use varcha_power::{POWER8, POWER9, POWER10, PPC64, decode, integer};

// The reference scope is explicit even if the decoder misses a row.
const SCOPE: &str = "
lbzx lbzux lhzx lhzux lhax lhaux lwzx lwzux lwax lwaux ldx ldux
stbx stbux sthx sthux stwx stwux stdx stdux
lhbrx lwbrx ldbrx sthbrx stwbrx stdbrx
lbzcix lhzcix lwzcix ldcix stbcix sthcix stwcix stdcix
lwat ldat stwat stdat
lbarx lharx lwarx ldarx lqarx stbcx. sthcx. stwcx. stdcx. stqcx.
lmw stmw lswi lswx stswi stswx lq stq plq pstq
rldicl rldicr rldic rldimi rldcl rldcr
mcrf crnor crandc crxor crnand crand creqv crorc cror
cmp cmpl cmprb cmpeqb setb setbc setbcr setnbc setnbcr mcrxrx
isel mfocrf mfcr mtocrf mtcrf mftb sync eieio
popcntb popcntw popcntd cmpb cntlzdm cnttzdm brw brd brh
cntlzw cntlzd cnttzw cnttzd srad srawi sradi extswsli extsh extsb extsw";

fn parse(line: &str) -> Option<(u32, u32)> {
    let bits = line.split_ascii_whitespace().take(6).collect::<String>();
    if bits.len() != 32 || !bits.bytes().all(|c| b"01./".contains(&c)) {
        return None;
    }
    let mask = |bit| bits.bytes().fold(0u32, |w, c| w << 1 | u32::from(c == bit));
    Some((mask(b'1'), mask(b'.')))
}

fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("Pass the Power ISA Appendix E text");
    let text = std::fs::read_to_string(path).unwrap();
    let table = text
        .split_once("Table E.1: Power ISA Instruction Set Sorted by Opcode")
        .unwrap()
        .1;
    let lines = table
        .lines()
        .take_while(|line| !line.starts_with("Table F.1"))
        .collect::<Vec<_>>();
    let scope: BTreeSet<_> = SCOPE.split_ascii_whitespace().collect();
    let mut matched = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (n, line) in lines.iter().enumerate() {
        let row: Vec<_> = line.split_ascii_whitespace().take(11).collect();
        if row.len() >= 4 && row[0] == "I" && matches!(row[2], "plq" | "pstq") && row[3] == "v3.1" {
            let name = row[2];
            if !matched.insert(name) {
                continue;
            }
            let (prefix, pmask) = parse(lines[n - 2]).unwrap();
            let (suffix, smask) = parse(lines[n - 1]).unwrap();
            assert_eq!(pmask, 0x0013_ffff);
            assert_eq!(smask, 0x03ff_ffff);
            for r in [0, 1] {
                let b = [
                    (prefix | r << 20 | 5).to_be_bytes(),
                    (suffix | 10 << 21 | 1).to_be_bytes(),
                ]
                .concat();
                let (i, _) =
                    decode(PPC64.with_options(POWER10), &b, 0, State::default(), true).unwrap();
                assert_eq!(i.mnemonic, name);
                assert_eq!(i.code, 0x0400_0000 | (suffix >> 26) << 1 | r);
                assert!(ids.insert(i.code));
            }
            continue;
        }
        if row.len() < 10 || !matches!(row[6], "I" | "II" | "III") {
            continue;
        }
        let Some((base, mut fields)) = parse(line) else {
            continue;
        };
        let index = 8 + usize::from(row[8] == "AMO");
        let name = row[index].trim_end_matches("[.]");
        if !scope.contains(name) || !matched.insert(name) {
            continue;
        }
        let record = name != row[index];
        if record {
            fields &= !1
        }
        // Table E.1 shows a full D field. Book I p.63 specifies a DQ
        // field with the low nibble reserved. Compare the latter layout.
        if name == "lq" {
            assert_eq!(fields, 0x03ff_ffff);
            fields &= !15
        }
        let operands = match name {
            "mftb" => 10 << 21 | 12 << 16 | 8 << 11,
            "mtocrf" | "mfocrf" => 10 << 21 | 0x80 << 12,
            "sync" => 1 << 21,
            _ => 10 << 21 | 3 << 16 | 6 << 11 | 0x540,
        };
        let level = match row[index + 1] {
            "v2.07" => POWER8,
            "v3.0" => POWER9,
            "v3.1" => POWER10,
            _ => 0,
        };
        for rc in 0..=u32::from(record) {
            let fixed = base | rc;
            let bytes = (fixed | operands & fields).to_be_bytes();
            let (i, _) = decode(PPC64.with_options(level), &bytes, 0, State::default(), true)
                .unwrap_or_else(|e| panic!("{name} {fixed:08x} {e:?}"));
            let expected = if rc == 0 {
                name.to_owned()
            } else {
                format!("{name}.")
            };
            assert_eq!(i.mnemonic, expected);
            assert_eq!(i.code, fixed, "{name}");
            assert_eq!(i.modifiers & varcha_power::ATOMIC_MEMORY != 0, index == 9);
            assert_eq!(
                i.modifiers & varcha_power::CACHE_INHIBITED != 0,
                row.get(10) == Some(&"HV")
            );
            let info = integer::encoding(&i).unwrap();
            assert_eq!(info.fixed_mask, !fields, "{name}");
            assert_eq!(info.fixed_bits, fixed, "{name}");
            assert!(ids.insert(fixed));
            if level != 0 {
                let older = match level {
                    POWER10 => POWER9,
                    POWER9 => POWER8,
                    _ => 0,
                };
                assert_eq!(
                    decode(PPC64.with_options(older), &bytes, 0, State::default(), true)
                        .unwrap_err(),
                    Error::Unsupported,
                    "{name}"
                );
            }
        }
    }
    assert_eq!(matched, scope, "missing rows in supplied table");
    assert_eq!((matched.len(), ids.len()), (111, 130));
    println!(
        "{} independent mnemonic rows, {} distinct form IDs",
        matched.len(),
        ids.len()
    );
}
