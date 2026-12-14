//! Self-consistency sweep of the compact A64 reader. For every word in the
//! selected part of the encoding space, on each oracle profile, the compact
//! view's form ID, modifiers, flow and availability, or its error, must
//! equal the general decoder's. With `--deep` the view's mnemonic, operands
//! and expansion must also equal the general record. Unlike the equality
//! oracle this needs no baseline and covers whole encoding groups, including
//! the register-field combinations that decide availability.
//!
//! Usage: sweep [--mask HEX --value HEX] [--profiles full,base,no-fp,apple]
//!        [--threads N] [--deep]
//! The default range is the whole 32-bit space on every profile.
use varcha_a64_c5::FULL;
use varcha_arm::{A64, APPLE_AMX, APPLE_M1_SYS, CompactDecoder, NO_FP, decode};
use varcha_core::{Profile, State};

const PROFILES: [(&str, Profile); 4] = [
    ("full", FULL),
    ("base", A64),
    ("no-fp", A64.with_options(NO_FP)),
    (
        "apple",
        FULL.with_options(FULL.options | APPLE_M1_SYS | APPLE_AMX),
    ),
];
const IP: u64 = 0x40_0000;

// Cases checked, cases that differ and the first differing words.
type Outcome<'a> = (u64, u64, Vec<(u32, &'a str)>);

fn check(d: &CompactDecoder, p: Profile, w: u32, deep: bool) -> bool {
    let b = w.to_le_bytes();
    let general = decode(p, &b, IP, State::default(), true);
    let view = d.read(&b, IP, State::default(), true);
    let head =
        |(i, _): &(varcha_core::Instruction<'_>, State)| (i.code, i.modifiers, i.flow, i.available);
    let brief = view
        .as_ref()
        .map(|(v, _)| (v.code(), v.modifiers(), v.flow(), v.is_available()));
    if general.as_ref().map(head).map_err(|e| *e) != brief.map_err(|e| *e) {
        return false;
    }
    if deep && let (Ok((i, _)), Ok((v, _))) = (&general, &view) {
        return v.mnemonic() == i.mnemonic && v.operands() == i.operands && v.expand() == *i;
    }
    true
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| -> Option<String> {
        let at = args.iter().position(|a| a == name)?;
        let value = args.remove(at + 1);
        args.remove(at);
        Some(value)
    };
    let hex = |s: String| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let mask = flag("--mask").map_or(0, hex);
    let value = flag("--value").map_or(0, hex);
    let threads: u64 = flag("--threads").map_or(3, |v| v.parse().unwrap());
    let names = flag("--profiles");
    let deep = args.iter().any(|a| a == "--deep");
    let profiles: Vec<(&str, Profile)> = PROFILES
        .into_iter()
        .filter(|(n, _)| names.as_ref().is_none_or(|s| s.split(',').any(|x| x == *n)))
        .collect();
    let chunk = (1u64 << 32).div_ceil(threads);
    let results: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let profiles = &profiles;
                scope.spawn(move || {
                    let decoders: Vec<_> = profiles
                        .iter()
                        .map(|&(n, p)| (n, p, CompactDecoder::new(p).unwrap()))
                        .collect();
                    let (mut checked, mut differ, mut bad) = (0u64, 0u64, Vec::new());
                    let end = ((t + 1) * chunk).min(1 << 32);
                    for w in (t * chunk..end).map(|w| w as u32) {
                        if w & mask != value {
                            continue;
                        }
                        for (n, p, d) in &decoders {
                            checked += 1;
                            if !check(d, *p, w, deep) {
                                differ += 1;
                                if bad.len() < 20 {
                                    bad.push((w, *n));
                                }
                            }
                        }
                    }
                    (checked, differ, bad)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let checked: u64 = results.iter().map(|r| r.0).sum();
    let differ: u64 = results.iter().map(|r| r.1).sum();
    for (w, n) in results.iter().flat_map(|r| r.2.iter()).take(40) {
        println!("differs: {n} {w:08x}");
    }
    println!("{checked} cases with mask {mask:08x} value {value:08x}, {differ} differences");
    if differ != 0 {
        std::process::exit(1);
    }
}
