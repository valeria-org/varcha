//! Zydis formatting and encoding rows for gate C4. Varcha's and iced's rows
//! come from benchmarks/c4. Usage: c4 ROUNDS MINIMUM [NAME 64 COUNT BINARY WIDTHS]...
use std::{env, fmt::Write as _, fs, io::Write, mem::size_of, ptr, time::Instant};

/// The address of each stream's first byte, as in benchmarks/c4.
const IP: u64 = 0x1_4000_1000;
const NAMES: [&str; 4] = ["format-intel", "format-att", "encode", "encode-decoded"];
const REASONS: [&str; 9] = [
    "",
    "no decode",
    "length",
    "no text",
    "no request",
    "request",
    "text",
    "target",
    "nop size hint",
];

#[repr(C)]
struct Check {
    chars: [u32; 2],
    length: u8,
    visible: u8,
    encoded_length: u8,
    kind: u8,
    reason: u8,
    encoded: [u8; 16],
    text: [[u8; 128]; 3],
}

/// c4.c's decoded stream, requests and formatters.
#[repr(C)]
struct Native {
    _opaque: [u8; 0],
}

unsafe extern "C" {
    fn c4_sizes(out: *mut usize) -> i32;
    fn c4_open(
        bytes: *const u8,
        len: usize,
        widths: *const u8,
        count: usize,
        ip: u64,
        out: *mut *mut Native,
    ) -> i32;
    fn c4_check(s: *const Native, index: usize, offset: usize, first: usize, out: *mut Check)
    -> i32;
    fn c4_pass(s: *const Native, operation: u32, out: *mut u64) -> i32;
    fn c4_close(s: *mut Native);
}

fn text(t: &[u8]) -> &str {
    let end = t.iter().position(|&b| b == 0).unwrap();
    std::str::from_utf8(&t[..end]).unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Stream {
    name: String,
    count: usize,
    native: *mut Native,
    // The native handle borrows these bytes. Drop closes it first.
    data: Vec<u8>,
    reference: [u64; 4],
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: c4_open returned this handle, and nothing uses it afterwards.
        unsafe { c4_close(self.native) }
    }
}

impl Stream {
    fn open(name: String, count: usize, data: Vec<u8>, widths: &[u8]) -> Stream {
        assert_eq!(widths.len(), count);
        let mut native = ptr::null_mut();
        // SAFETY: c4.c reads both slices and keeps a pointer to `data`, whose
        // heap storage stays in place until Drop closes the handle.
        let status =
            unsafe { c4_open(data.as_ptr(), data.len(), widths.as_ptr(), count, IP, &mut native) };
        assert_eq!(status, 0, "{name}: c4.c line {status}");
        Stream {
            name,
            count,
            native,
            data,
            reference: [0; 4],
        }
    }

    /// The untimed gate. Every encoding has to decode back to the same
    /// instruction, either as the original bytes or as an equivalent form.
    fn check(&mut self, log: &mut fs::File, encodings: &mut fs::File) -> usize {
        let mut check = Check {
            chars: [0; 2],
            length: 0,
            visible: 0,
            encoded_length: 0,
            kind: 0,
            reason: 0,
            encoded: [0; 16],
            text: [[0; 128]; 3],
        };
        let (mut offset, mut first) = (0, 0);
        let mut chars = [0u64; 2];
        let mut kinds = [0usize; 3];
        let mut lengths = [0usize; 3];
        let mut hints = 0;
        for k in 0..self.count {
            // SAFETY: c4.c fills one repr(C) record for an index below the count.
            let status = unsafe { c4_check(self.native, k, offset, first, &mut check) };
            assert_eq!(status, 0, "{}+{offset:#x}: c4.c line {status}", self.name);
            let length = usize::from(check.length);
            let encoded = &check.encoded[..usize::from(check.encoded_length)];
            let original = &self.data[offset..offset + length];
            for style in 0..2 {
                chars[style] += u64::from(check.chars[style]);
                self.reference[style] += u64::from(check.text[style][0]);
            }
            self.reference[2] += encoded.len() as u64;
            self.reference[3] += encoded.len() as u64;
            kinds[usize::from(check.kind)] += 1;
            if check.kind == 1 {
                lengths[(encoded.len().cmp(&length) as i8 + 1) as usize] += 1;
                hints += usize::from(check.reason == 8);
            }
            if check.kind != 0 {
                writeln!(
                    encodings,
                    "{},{offset},{},{},{},{},\"{}\",\"{}\"",
                    self.name,
                    hex(original),
                    hex(encoded),
                    ["identical", "equivalent", "different"][usize::from(check.kind)],
                    REASONS[usize::from(check.reason)],
                    text(&check.text[0]),
                    text(&check.text[2])
                )
                .unwrap();
            }
            offset += length;
            first += usize::from(check.visible);
        }
        assert_eq!(offset, self.data.len());
        writeln!(
            log,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.name,
            self.data.len(),
            self.count,
            chars[0],
            chars[1],
            kinds[0],
            kinds[1],
            lengths[0],
            lengths[1],
            lengths[2],
            hints,
            kinds[2],
            self.reference[0],
            self.reference[1],
            self.reference[2]
        )
        .unwrap();
        kinds[2]
    }

    fn pass(&self, operation: usize) {
        let mut out = [0u64; 2];
        // SAFETY: the handle is open and c4.c fills two u64 elements.
        let status = unsafe { c4_pass(self.native, operation as u32, out.as_mut_ptr()) };
        assert_eq!(status, 0, "{} {}: c4.c line {status}", self.name, NAMES[operation]);
        assert_eq!(
            out,
            [self.count as u64, self.reference[operation]],
            "{} {}",
            self.name,
            NAMES[operation]
        );
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let rounds: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
    let minimum: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
    assert!(minimum > 0 && rounds % NAMES.len() == 0);
    let mut sizes = [0usize; 6];
    // SAFETY: c4.c writes exactly six size_t elements.
    assert_eq!(unsafe { c4_sizes(sizes.as_mut_ptr()) }, 0);
    assert_eq!(size_of::<Check>(), sizes[0]);
    let mut layout = fs::File::create("c4-sizes.csv").unwrap();
    writeln!(layout, "type,bytes").unwrap();
    for (name, n) in [
        "ZydisDecoder",
        "ZydisDecodedInstruction",
        "ZydisDecodedOperand",
        "ZydisEncoderRequest",
        "ZydisFormatter",
    ]
    .iter()
    .zip(&sizes[1..])
    {
        writeln!(layout, "{name},{n}").unwrap();
    }
    let mut checks = fs::File::create("c4-checks.csv").unwrap();
    writeln!(checks, "stream,bytes,instructions,intel_chars,att_chars,identical,equivalent,shorter,same_length,longer,nop_size_hint,different,intel_sum,att_sum,encoded_bytes").unwrap();
    let mut encodings = fs::File::create("c4-encodings.csv").unwrap();
    writeln!(
        encodings,
        "stream,offset,original,encoded,kind,reason,intel,decoded_back"
    )
    .unwrap();
    let mut streams = Vec::new();
    let mut different = 0;
    while let Some(name) = args.next() {
        let name = name.into_string().unwrap();
        assert_eq!(args.next().unwrap(), "64", "{name}: C4 streams are x86-64");
        let count = args.next().unwrap().to_str().unwrap().parse().unwrap();
        let data = fs::read(args.next().unwrap()).unwrap();
        let widths = fs::read(args.next().unwrap()).unwrap();
        let mut s = Stream::open(name, count, data, &widths);
        different += s.check(&mut checks, &mut encodings);
        eprintln!("{} checked {count}", s.name);
        streams.push(s);
    }
    assert!(!streams.is_empty());
    drop(checks);
    drop(encodings);
    assert_eq!(
        different, 0,
        "encodings that decode to another instruction, see c4-encodings.csv"
    );
    // Each operation runs once untimed before the first sample.
    for s in &streams {
        for operation in 0..NAMES.len() {
            s.pass(operation);
        }
    }
    if rounds == 0 {
        return;
    }
    let mut samples =
        String::from("stream,round,slot,operation,passes,instructions,checksum,ns\n");
    for round in 0..rounds {
        for j in 0..streams.len() {
            let s = &streams[(j + round) % streams.len()];
            let passes = minimum.div_ceil(s.count);
            for slot in 0..NAMES.len() {
                let operation = (slot + round) % NAMES.len();
                let start = Instant::now();
                for _ in 0..passes {
                    s.pass(operation);
                }
                let ns = start.elapsed().as_nanos();
                writeln!(
                    samples,
                    "{},{round},{slot},{},{passes},{},{},{ns}",
                    s.name,
                    NAMES[operation],
                    s.count * passes,
                    s.reference[operation]
                )
                .unwrap();
            }
        }
    }
    fs::write("c4-samples.csv", samples).unwrap();
}
