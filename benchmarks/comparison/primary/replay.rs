//! Diagnostic only. Identify changes to the private expansion plan without
//! adding instrumentation to the measured libraries or any public API.
use std::{env, fs, path::Path};

#[derive(Default)]
struct Stream {
    bytes: Vec<u8>,
    widths: Vec<u8>,
    checksum: u64,
}

impl Stream {
    fn append(&mut self, bytes: &[u8], code: u32) {
        self.bytes.extend_from_slice(bytes);
        self.widths.push(bytes.len() as u8);
        self.checksum += (self.bytes.len() as u64 ^ u64::from(code)) + 1;
    }

    fn save(&self, out: &Path, stem: &str) {
        assert!(!self.widths.is_empty());
        eprintln!(
            "{stem} {} instructions, checksum {}",
            self.widths.len(),
            self.checksum
        );
        fs::write(out.join(format!("{stem}.bin")), &self.bytes).unwrap();
        fs::write(out.join(format!("{stem}.widths")), &self.widths).unwrap();
    }
}

fn plan(view: impl std::fmt::Debug) -> &'static str {
    let debug = format!("{view:?}");
    ["Plain", "Packed", "Replay"]
        .into_iter()
        .find(|name| debug.contains(&format!("plan: {name}")))
        .expect("update the diagnostic for this revision's Debug output")
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [corpus, out] = args.as_slice() else {
        panic!("expected input corpus directory and output directory");
    };
    let corpus = Path::new(corpus);
    let out = Path::new(out);
    fs::create_dir_all(out).unwrap();
    let old = archived_x86::CompactDecoder::new(archived_x86::DEFAULT).unwrap();
    let new = current_x86::CompactDecoder::new(current_x86::DEFAULT).unwrap();
    let mut replay = Stream::default();
    let mut changed = Stream::default();
    println!("stream,instructions,replay_before,replay_after,packed_before,packed_after");
    for name in ["sse", "avx", "evex", "backend", "cpp", "holdout", "mixed"] {
        let data = fs::read(corpus.join(format!("{name}.bin"))).unwrap();
        let widths = fs::read(corpus.join(format!("{name}.widths"))).unwrap();
        let mut pos = 0;
        let mut counts = [0; 4];
        for &w in &widths {
            let input = &data[pos..];
            let a = old.decode(input, pos as u64, true).unwrap();
            let b = new.decode(input, pos as u64, true).unwrap();
            assert_eq!(a.bytes(), &input[..usize::from(w)]);
            assert_eq!(b.bytes(), a.bytes());
            assert_eq!(b.code(), a.code());
            assert!(a.is_available() && b.is_available());
            assert_eq!(b.mnemonic(), a.mnemonic());
            let (before, after) = (plan(a), plan(b));
            for (i, label) in [before, after].into_iter().enumerate() {
                counts[i] += usize::from(label == "Replay");
                counts[i + 2] += usize::from(label == "Packed");
            }
            if before == "Replay" {
                replay.append(a.bytes(), a.code());
            }
            if before != after {
                assert_eq!((before, after), ("Replay", "Packed"));
                changed.append(a.bytes(), a.code());
            }
            pos += usize::from(w);
        }
        assert_eq!(pos, data.len());
        let [a, b, c, d] = counts;
        println!("{name},{},{a},{b},{c},{d}", widths.len());
    }
    replay.save(out, "replay");
    changed.save(out, "supplemental");
}
