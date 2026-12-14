//! Optional independent comparison against the opcode appendix in Power ISA
//! 3.1C. Pass the extracted text of Appendix E as the only argument.
use std::collections::BTreeSet;
use varcha_core::State;
use varcha_power::{
    POWER10, PPC64, decode,
    vector::{self, Level},
};

fn selected(primary: u32, name: &str) -> bool {
    match primary {
        4 => !name.starts_with("madd"),
        6 | 60 => true,
        31 | 57 | 61 => ["lv", "stv", "lx", "stx", "mfvsr", "mtvsr"]
            .iter()
            .any(|prefix| name.starts_with(prefix)),
        _ => false,
    }
}
fn parse_bits(text: &str) -> Option<(u32, u32)> {
    let bits = text.split_ascii_whitespace().take(6).collect::<String>();
    if bits.len() != 32 || !bits.bytes().all(|c| b"01./".contains(&c)) {
        return None;
    }
    let mask = |bit| bits.bytes().fold(0u32, |w, c| w << 1 | u32::from(c == bit));
    Some((mask(b'1'), mask(b'.')))
}

// Appendix E identifies the matrix rows explicitly, independently of
// the sets of selectors recognized by the decoder.
fn check_mma(lines: &[&str]) {
    let mut names = BTreeSet::new();
    let mut prefixed = 0;
    for (n, &line) in lines.iter().enumerate() {
        let Some((_, desc)) = line.split_once(" MMA MMA ") else {
            continue;
        };
        let mut words = desc.split_ascii_whitespace();
        let name = words.next().unwrap();
        assert_eq!(words.next(), Some("v3.1"));
        assert!(names.insert(name), "{name}");
        let pair = name.starts_with("pm");
        let (fixed, fields) = parse_bits(lines[n - usize::from(pair)]).unwrap();
        let mut bytes = Vec::new();
        let prefix = if pair {
            let (bits, mut mask) = parse_bits(lines[n - 2]).unwrap();
            if name.starts_with("pmxvf64ger") {
                // Table E.1 gives all Y bits to the operand. Book I pp. 903–905
                // specifies only two columns. LLVM also shifts YMSK left by two.
                assert_eq!(mask, 0xff);
                mask &= !3;
            }
            prefixed += 1;
            bytes.extend(bits.to_be_bytes());
            Some((bits, mask))
        } else {
            None
        };
        // AT=0 with XA and XB both set to 32 avoids accumulator overlap.
        bytes.extend((fixed | fields & 6).to_be_bytes());
        let (i, _) = decode(
            PPC64.with_options(POWER10),
            &bytes,
            0,
            State::default(),
            true,
        )
        .unwrap_or_else(|e| panic!("{name} {e:?}"));
        assert_eq!(i.mnemonic, name);
        assert_eq!(vector::required(&i), Some(Level::Power10));
        assert!(vector::mma::info(&i).is_some());
        let e = vector::encoding(&i).unwrap();
        assert_eq!((e.fixed_bits, !e.fixed_mask), (fixed, fields), "{name}");
        if let Some(expected) = prefix {
            assert_eq!(
                (e.prefix_fixed_bits, !e.prefix_fixed_mask),
                expected,
                "{name}"
            );
        } else {
            assert_eq!((e.prefix_fixed_bits, e.prefix_fixed_mask), (0, 0));
        }
    }
    assert_eq!((names.len(), prefixed), (61, 29));
    println!("61 MMA opcode rows matched, including {prefixed} masked pairs");
}
fn main() {
    let input = std::env::args_os()
        .nth(1)
        .expect("Pass the Power ISA v3.1C appendix text");
    let text = std::fs::read_to_string(input).unwrap();
    let (_, table) = text
        .split_once("Table E.1: Power ISA Instruction Set Sorted by Opcode")
        .unwrap();
    let mut names = BTreeSet::new();
    let mut errors = Vec::new();
    let mut checked = 0;
    let lines = table
        .lines()
        .take_while(|line| !line.starts_with("Table F.1"))
        .collect::<Vec<_>>();
    for (n, &line) in lines.iter().enumerate() {
        let row: Vec<_> = line.split_ascii_whitespace().take(10).collect();
        if n >= 2
            && row.len() >= 4
            && row[0] == "I"
            && row[3] == "v3.1"
            && ["plx", "pstx", "xx"]
                .iter()
                .any(|op| row[2].starts_with(op))
        {
            let Some((pfx, pfields)) = parse_bits(lines[n - 2]) else {
                continue;
            };
            let Some((sfx, sfields)) = parse_bits(lines[n - 1]) else {
                continue;
            };
            if pfx >> 26 != 1 || !names.insert(row[2]) {
                continue;
            }
            for pc in [0, 1 << 20] {
                if pc & pfields != pc {
                    continue;
                }
                let bytes = [(pfx | pc).to_be_bytes(), sfx.to_be_bytes()].concat();
                let i = decode(
                    PPC64.with_options(POWER10),
                    &bytes,
                    0,
                    State::default(),
                    true,
                )
                .unwrap()
                .0;
                let e = vector::encoding(&i).unwrap();
                assert_eq!(i.mnemonic, row[2]);
                assert_eq!(vector::required(&i), Some(Level::Power10));
                assert_eq!((e.fixed_bits, !e.fixed_mask), (sfx, sfields));
                assert_eq!(
                    (e.prefix_fixed_bits, !e.prefix_fixed_mask),
                    (pfx | pc, pfields & !(1 << 20))
                );
                checked += 1;
            }
            continue;
        }
        if row.len() != 10 || row[6] != "I" {
            continue;
        }
        let Some((base, fields)) = parse_bits(line) else {
            continue;
        };
        let name = row[8];
        if !selected(base >> 26, name) || !names.insert(name) {
            continue;
        }
        let level = match row[9] {
            "v2.03" => Level::Vmx,
            "v2.06" => Level::Vsx,
            "v2.07" => Level::Power8,
            "v3.0" | "v3.0B" => Level::Power9,
            "v3.1" => Level::Power10,
            _ => panic!("{line}"),
        };
        let rc = name.ends_with("[.]");
        let fields = fields & !(u32::from(rc) << 10);
        let full = PPC64.with_options(POWER10);
        for record in 0..=u32::from(rc) {
            let mut mnemonic = name.trim_end_matches("[.]").to_string();
            if record == 1 {
                mnemonic.push('.')
            }
            let fixed = base | record << 10;
            // A zero selector is reserved for lxvkq.
            let bytes = (fixed | if name == "lxvkq" { 1 << 11 } else { 0 }).to_be_bytes();
            match decode(full,&bytes,0,State::default(),true){
                Ok((i,_)) if i.mnemonic==mnemonic && vector::required(&i)==Some(level) && i.code==fixed &&
                    vector::encoding(&i).is_some_and(|e|e.fixed_mask==!fields)=>checked+=1,
                Ok((i,_))=>errors.push(format!("{mnemonic} {fixed:08x} {level:?} fields {fields:08x} decoded as {} {:08x} {:?} fields {:08x}",i.mnemonic,i.code,vector::required(&i),vector::encoding(&i).map_or(0,|e|!e.fixed_mask))),
                Err(e)=>errors.push(format!("{mnemonic} {fixed:08x} {e:?}")),
            }
        }
    }
    println!(
        "{} original mnemonic rows, {checked} matching encoding forms",
        names.len()
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!((names.len(), checked), (644, 687));
    check_mma(&lines);
}
