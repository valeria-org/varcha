//! Stream filter for a mishegos campaign. See fuzz/mishegos/README.md.
//!
//! Reads mishegos's raw output on stdin and compares every worker's verdict
//! with the reference worker (`varcha` by default). As in the fuzzer, a
//! verdict is a length (S_SUCCESS) or a rejection (S_FAILURE or S_PARTIAL),
//! and two rejections agree. Each input on which some worker disagrees is
//! written to stdout as a tab-separated line: the input in hex, then one
//! field per worker, `STATUS LEN TEXT` with the text escaped. The first
//! line names the workers. A record is written once for each distinct set
//! of verdicts on the same input. `--dups` lists the records that occurred
//! more than once, as the input, the verdicts and the count. The statistics file gets the input
//! counts and, per worker, its statuses and its comparison with the
//! reference. The filter stops after `--limit` inputs or `--seconds` of
//! wall time, which closes the pipe and ends mishegos.
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::time::Instant;

const USAGE: &str =
    "mishegos-filter [--reference NAME] [--limit N] [--seconds S] [--stats FILE] [--dups FILE]";

const S_NONE: u32 = 0;
const S_SUCCESS: u32 = 1;
const S_FAILURE: u32 = 2;
const S_CRASH: u32 = 3;
const S_PARTIAL: u32 = 4;

/// Per-worker counters. The comparison fields are relative to the reference.
#[derive(Default, Clone)]
struct Counts {
    status: [u64; 6],
    agree_len: u64,
    agree_reject: u64,
    ref_accepts_worker_rejects: u64,
    ref_rejects_worker_accepts: u64,
    length_differs: u64,
    crash: u64,
    other: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Len(u16),
    Reject,
    Crash,
    Other,
}

fn verdict(status: u32, ndecoded: u16) -> Verdict {
    match status {
        S_SUCCESS => Verdict::Len(ndecoded),
        S_FAILURE | S_PARTIAL => Verdict::Reject,
        S_CRASH => Verdict::Crash,
        _ => Verdict::Other,
    }
}

struct Output {
    status: u32,
    ndecoded: u16,
    text: Vec<u8>,
}

/// Short worker name from a shared-object path.
fn worker_name(soname: &[u8]) -> String {
    let s = String::from_utf8_lossy(soname);
    let base = s.rsplit('/').next().unwrap_or(&s);
    let base = base.strip_suffix(".so").unwrap_or(base);
    match base {
        "libyaxpeax_x86_mishegos" => "yaxpeax".to_string(),
        b => b.to_string(),
    }
}

fn status_char(status: u32) -> char {
    match status {
        S_NONE => 'N',
        S_SUCCESS => 'S',
        S_FAILURE => 'F',
        S_CRASH => 'C',
        S_PARTIAL => 'P',
        _ => 'U',
    }
}

/// Escapes tab, newline, carriage return and backslash; drops a trailing newline.
fn escape(out: &mut Vec<u8>, text: &[u8]) {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    for &b in text {
        match b {
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0 => break,
            _ => out.push(b),
        }
    }
}

fn read_exact<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("mishegos-filter: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut reference = "varcha".to_string();
    let mut limit = u64::MAX;
    let mut seconds = f64::INFINITY;
    let mut stats_path = None;
    let mut dups_path = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or(format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--reference" => reference = val()?,
            "--limit" => limit = val()?.parse().map_err(|e| format!("limit: {e}"))?,
            "--seconds" => seconds = val()?.parse().map_err(|e| format!("seconds: {e}"))?,
            "--stats" => stats_path = Some(val()?),
            "--dups" => dups_path = Some(val()?),
            _ => return Err(format!("unknown argument {a}\n{USAGE}")),
        }
    }

    let stdin = io::stdin();
    let mut input = BufReader::with_capacity(1 << 22, stdin.lock());
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(1 << 22, stdout.lock());
    let start = Instant::now();

    let mut names: Vec<String> = Vec::new();
    let mut counts: Vec<Counts> = Vec::new();
    let mut reference_index = None;
    let mut outputs: Vec<Output> = Vec::new();
    // Occurrences of each divergent record, keyed by a 128-bit hash of its
    // identity: the input and every worker's status and length. Workers
    // that read past the input can give different verdicts for the same
    // bytes, so these are separate records. The identity text is kept for
    // records that occur more than once.
    let mut seen: HashMap<u128, u32> = HashMap::new();
    let mut repeated: HashMap<u128, String> = HashMap::new();
    let mut identity = String::new();
    let mut total = 0u64;
    let mut divergent = 0u64;
    let mut written = 0u64;
    let mut line = Vec::with_capacity(4096);
    let mut soname = Vec::new();

    'records: while total < limit {
        if total & 0xffff == 0 && start.elapsed().as_secs_f64() >= seconds {
            break;
        }
        let mut word = [0u8; 4];
        if !read_exact(&mut input, &mut word).map_err(|e| e.to_string())? {
            break;
        }
        let nworkers = u32::from_le_bytes(word) as usize;
        let mut slot = [0u8; 16];
        if !read_exact(&mut input, &mut slot).map_err(|e| e.to_string())? {
            break;
        }
        let len = (slot[0] as usize).min(15);
        outputs.clear();
        for w in 0..nworkers {
            let mut header = [0u8; 8];
            if !read_exact(&mut input, &mut header).map_err(|e| e.to_string())? {
                break 'records;
            }
            let n = u64::from_le_bytes(header) as usize;
            soname.resize(n, 0);
            if !read_exact(&mut input, &mut soname).map_err(|e| e.to_string())? {
                break 'records;
            }
            let mut fixed = [0u8; 8];
            if !read_exact(&mut input, &mut fixed).map_err(|e| e.to_string())? {
                break 'records;
            }
            let status = u32::from_le_bytes(fixed[0..4].try_into().unwrap());
            let ndecoded = u16::from_le_bytes(fixed[4..6].try_into().unwrap());
            let tlen = u16::from_le_bytes(fixed[6..8].try_into().unwrap()) as usize;
            let mut text = vec![0u8; tlen];
            if !read_exact(&mut input, &mut text).map_err(|e| e.to_string())? {
                break 'records;
            }
            if names.len() == w {
                let name = worker_name(&soname);
                if name == reference {
                    reference_index = Some(w);
                }
                names.push(name);
                counts.push(Counts::default());
            }
            outputs.push(Output {
                status,
                ndecoded,
                text,
            });
        }
        if names.len() != nworkers {
            return Err(format!("worker count changed to {nworkers}"));
        }
        let r = reference_index.ok_or(format!("no worker named {reference}"))?;
        if total == 0 {
            line.clear();
            line.extend_from_slice(b"input");
            for n in &names {
                line.push(b'\t');
                line.extend_from_slice(n.as_bytes());
            }
            line.push(b'\n');
            out.write_all(&line).map_err(|e| e.to_string())?;
        }
        total += 1;
        let rv = verdict(outputs[r].status, outputs[r].ndecoded);
        let mut differs = false;
        for (w, o) in outputs.iter().enumerate() {
            let c = &mut counts[w];
            c.status[(o.status as usize).min(5)] += 1;
            let wv = verdict(o.status, o.ndecoded);
            match (rv, wv) {
                (Verdict::Len(a), Verdict::Len(b)) if a == b => c.agree_len += 1,
                (Verdict::Reject, Verdict::Reject) => c.agree_reject += 1,
                (Verdict::Len(_), Verdict::Reject) => c.ref_accepts_worker_rejects += 1,
                (Verdict::Reject, Verdict::Len(_)) => c.ref_rejects_worker_accepts += 1,
                (Verdict::Len(_), Verdict::Len(_)) => c.length_differs += 1,
                (_, Verdict::Crash) | (Verdict::Crash, _) => c.crash += 1,
                _ => c.other += 1,
            }
            if w != r && !c_agree(rv, wv) {
                differs = true;
            }
        }
        if !differs {
            continue;
        }
        divergent += 1;
        // Bytes after the input length are left over from earlier inputs.
        identity.clear();
        for b in &slot[1..1 + len] {
            identity += &format!("{b:02x}");
        }
        for (w, o) in outputs.iter().enumerate() {
            identity.push(if w == 0 { '\t' } else { ',' });
            identity.push(status_char(o.status));
            identity += &o.ndecoded.to_string();
        }
        let key = hash128(identity.as_bytes());
        let n = seen.entry(key).or_insert(0);
        *n += 1;
        if *n > 1 {
            repeated.entry(key).or_insert_with(|| identity.clone());
            continue;
        }
        written += 1;
        line.clear();
        for b in &slot[1..1 + len] {
            line.extend_from_slice(format!("{b:02x}").as_bytes());
        }
        for o in &outputs {
            line.push(b'\t');
            line.push(status_char(o.status) as u8);
            line.push(b' ');
            line.extend_from_slice(o.ndecoded.to_string().as_bytes());
            line.push(b' ');
            escape(&mut line, &o.text);
        }
        line.push(b'\n');
        out.write_all(&line).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    let elapsed = start.elapsed().as_secs_f64();

    let mut report = BTreeMap::new();
    report.insert("inputs".to_string(), total.to_string());
    report.insert("divergent".to_string(), divergent.to_string());
    report.insert("unique-divergent".to_string(), written.to_string());
    report.insert("seconds".to_string(), format!("{elapsed:.1}"));
    report.insert("reference".to_string(), reference.clone());
    let mut text = String::new();
    for (k, v) in &report {
        text += &format!("{k}\t{v}\n");
    }
    text += "worker\tsuccess\tfailure\tpartial\tcrash\tnone\tunknown\tagree-len\tagree-reject\tref-accepts-worker-rejects\tref-rejects-worker-accepts\tlength-differs\tcrash-pair\tother\n";
    for (n, c) in names.iter().zip(&counts) {
        let s = c.status;
        text += &format!(
            "{n}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            s[S_SUCCESS as usize],
            s[S_FAILURE as usize],
            s[S_PARTIAL as usize],
            s[S_CRASH as usize],
            s[S_NONE as usize],
            s[5],
            c.agree_len,
            c.agree_reject,
            c.ref_accepts_worker_rejects,
            c.ref_rejects_worker_accepts,
            c.length_differs,
            c.crash,
            c.other
        );
    }
    // Inputs that occurred more than once, with their counts, so that the
    // triage can weight each written record.
    if let Some(p) = &dups_path {
        let mut d = String::new();
        for (k, id) in &repeated {
            d += &format!("{id}\t{}\n", seen[k]);
        }
        std::fs::write(p, d).map_err(|e| format!("{p}: {e}"))?;
    }
    match stats_path {
        Some(p) => std::fs::write(&p, text).map_err(|e| format!("{p}: {e}"))?,
        None => eprint!("{text}"),
    }
    // Returning closes stdin, so mishegos stops at its next write.
    Ok(())
}

/// Two FNV-1a 64-bit hashes with different offset bases.
fn hash128(bytes: &[u8]) -> u128 {
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0x6c62_272e_07bb_0142;
    for &x in bytes {
        a = (a ^ u64::from(x)).wrapping_mul(0x0000_0100_0000_01b3);
        b = (b ^ u64::from(x)).wrapping_mul(0x0000_0100_0000_01b3);
        b = b.rotate_left(5);
    }
    (u128::from(a) << 64) | u128::from(b)
}

fn c_agree(a: Verdict, b: Verdict) -> bool {
    match (a, b) {
        (Verdict::Len(x), Verdict::Len(y)) => x == y,
        (Verdict::Reject, Verdict::Reject) => true,
        _ => false,
    }
}
