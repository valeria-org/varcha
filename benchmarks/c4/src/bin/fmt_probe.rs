//! Print every x86 listing style for hexadecimal inputs.
//! Usage: fmt_probe MODE HEX...
use varcha::{Profile, State, Syntax, x86};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode: u32 = args[1].parse().unwrap();
    let profile = Profile { mode, ..x86::DEFAULT };
    for raw in &args[2..] {
        let bytes: Vec<u8> = (0..raw.len() / 2)
            .map(|k| u8::from_str_radix(&raw[2 * k..2 * k + 2], 16).unwrap())
            .collect();
        match x86::decode(profile, &bytes, 0x1000, State::default(), true) {
            Ok((i, _)) => {
                for syntax in [Syntax::Intel, Syntax::Masm, Syntax::Nasm, Syntax::Gas, Syntax::Fast] {
                    let mut s = String::new();
                    x86::format(&i, syntax, &mut s).unwrap();
                    println!("{raw}\t{syntax:?}\t{s}");
                }
            }
            Err(e) => println!("{raw}\t{e:?}"),
        }
    }
}
