//! Equality of the packed record with the full decoder across XED witness
//! inputs and seeded random inputs. Usage: check INPUTS.tsv [RANDOM_COUNT]
use varcha::{Effects, State, Target, named_profile, x86};
fn hex(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn main() {
    assert_eq!(std::mem::size_of::<x86::Inst>(), 48);
    let args: Vec<String> = std::env::args().collect();
    let inputs = std::fs::read_to_string(&args[1]).unwrap();
    let randoms: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(0);
    let mut names = vec!["x86-16", "x86-32", "x86-64", "x86-16-early", "x86-knc"];
    let mut profiles: Vec<_> = names.iter().map(|n| named_profile(Target::X86, n).unwrap()).collect();
    for n in ["x86-16", "x86-32", "x86-64"] {
        let p = named_profile(Target::X86, n).unwrap();
        profiles.push(p.with_options(p.options | x86::STRICT_ENCODING));
        names.push("strict");
    }
    let decoders: Vec<_> = profiles.iter().map(|p| x86::CompactDecoder::new(*p).unwrap()).collect();
    let (mut ok, mut errs, mut bad) = (0u64, 0u64, 0u64);
    let mut check = |b: &[u8], ip: u64| {
        for (k, p) in profiles.iter().enumerate() {
            for last in [true, false] {
                let full = x86::decode(*p, b, ip, State::default(), last);
                let packed = decoders[k].decode_inst(b, ip, last);
                match (full, packed) {
                    (Err(a), Err(c)) if a == c => errs += 1,
                    (Ok((mut i, _)), Ok(inst)) => {
                        i.effects = Effects::default();
                        let back = inst.to_instruction(*p, b);
                        let repack = x86::Inst::from_instruction(&i);
                        if back != i || repack != Ok(inst) || inst.mnemonic() != i.mnemonic || inst.mode() != p.mode {
                            bad += 1;
                            if bad <= 10 { eprintln!("MISMATCH {} {:02x?}\n  full {:?}\n  back {:?}", names[k], b, i, back); }
                        } else { ok += 1 }
                    }
                    (a, c) => { bad += 1; if bad <= 10 { eprintln!("RESULT {} {:02x?} full {:?} packed {:?}", names[k], b, a.map(|x| x.0.mnemonic), c.map(|x| x.mnemonic())); } }
                }
            }
        }
    };
    for line in inputs.lines().skip(1) {
        let b = hex(line.split('\t').next().unwrap());
        check(&b, 0x1000); check(&b, u64::MAX - 2); check(&b, 0xfffe);
    }
    let mut s: u64 = 0x2545f4914f6cdd1d;
    let mut next = || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    let leads = [0x66u8, 0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x26, 0x64, 0x65, 0x0f, 0xc4, 0xc5, 0x62, 0x8f, 0xd5, 0x48, 0x41, 0x4c];
    for _ in 0..randoms {
        let mut b = [0u8; 15];
        for x in b.iter_mut() { *x = next() as u8; }
        let k = (next() % 4) as usize;
        for j in 0..k { b[j] = leads[(next() % leads.len() as u64) as usize]; }
        let cut = 1 + (next() % 15) as usize;
        check(&b[..cut], next());
    }
    println!("ok {ok} matching-errors {errs} mismatches {bad}");
    if bad != 0 { std::process::exit(1) }
}
