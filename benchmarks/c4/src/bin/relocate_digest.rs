//! Relocation output digests for comparing two builds of the layout engine.
//! Usage: relocate_digest INPUT_DIR. Prints bytes, instruction count, a
//! digest of the output and of every mapping, and the elapsed time.
use std::hash::{DefaultHasher, Hash, Hasher};
use varcha::{CodeBlock, Mapping, Statement, x86};
fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let bytes = std::fs::read(dir.join(format!("{name}.bin"))).unwrap();
        for moved in [0x1_4000_1000u64 + 0x0100_0000, 0x1_4000_1000 - 0x0080_0000, 0x1_4000_1000] {
            let n = bytes.len();
            let mut slots = vec![Statement::Data(&[]); n];
            let mut map = vec![Mapping::default(); n];
            let mut out = vec![0u8; 3 * n];
            let t = std::time::Instant::now();
            let r = varcha::relocate(CodeBlock { profile: x86::DEFAULT, bytes: &bytes, ip: 0x1_4000_1000, base: moved }, &mut slots, &mut map, &mut out);
            let el = t.elapsed();
            let mut h = DefaultHasher::new();
            match r {
                Ok(r) => {
                    out[..r.bytes].hash(&mut h);
                    for m in &map[..r.instructions] { (m.ip, m.offset, m.len, m.source, m.widened, m.group_len).hash(&mut h); }
                    println!("{name} {moved:#x} ok bytes={} insts={} digest={:016x} {:?}", r.bytes, r.instructions, h.finish(), el);
                }
                Err(e) => println!("{name} {moved:#x} err {e:?} {:?}", el),
            }
        }
    }
}
