//! D2: streaming at every input split. A sequence is decoded once as a
//! whole final buffer (the reference). Then, for every split point, the
//! prefix is fed as non-final input and the remainder resumed as final
//! input through the full, compact and summary visitors; the prefix alone
//! is also decoded as final input, and `checkpoint_at` is asked for the
//! split position.
use crate::sink::{Sink, hex};
use varcha::{Checkpoint, Error, NativeDecoder, NativeRecord, Profile, State, Summary, Target};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rec {
    at: Checkpoint,
    len: usize,
    summary: Summary,
    /// Debug image of the full instruction (operands, effects, flow...).
    full: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Visitor {
    Full,
    Compact,
    Records,
    Summaries,
}

const VISITORS: [Visitor; 4] = [
    Visitor::Full,
    Visitor::Compact,
    Visitor::Records,
    Visitor::Summaries,
];

struct Run {
    recs: Vec<Rec>,
    result: Result<usize, Error>,
    cursor: Checkpoint,
}

fn visit(
    which: Visitor,
    p: Profile,
    native: &NativeDecoder,
    bytes: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    recs: &mut Vec<Rec>,
) -> Result<usize, Error> {
    match which {
        Visitor::Full => varcha::visit(p, bytes, cursor, final_input, usize::MAX, |d| {
            recs.push(Rec {
                at: d.origin(),
                len: d.bytes.len(),
                summary: d.summary(),
                full: Some(format!("{:?}", d.edit())),
            });
            Ok(())
        }),
        Visitor::Compact => {
            varcha::visit_compact(native, bytes, cursor, final_input, usize::MAX, |at, v| {
                let e = v.expand();
                recs.push(Rec {
                    at,
                    len: v.bytes().len(),
                    summary: v.summary(at.position),
                    full: Some(format!("{e:?}")),
                });
                Ok(())
            })
        }
        Visitor::Records => {
            let start_pos = cursor.position;
            varcha::visit_records(native, bytes, cursor, final_input, usize::MAX, |at, r| {
                let len = r.len();
                let off = at.position - start_pos;
                let src = &bytes[off..off + len];
                let mut e = r.to_instruction(p, src);
                if matches!(r, NativeRecord::X86(_)) {
                    e.effects = r.effects(p)?;
                }
                recs.push(Rec {
                    at,
                    len,
                    summary: Summary::from_instruction(&e, at.position),
                    full: Some(format!("{e:?}")),
                });
                Ok(())
            })
        }
        Visitor::Summaries => {
            varcha::visit_summaries(p, bytes, cursor, final_input, usize::MAX, |e| {
                recs.push(Rec {
                    at: Checkpoint {
                        position: e.position,
                        ip: e.ip,
                        state: State::default(),
                    },
                    len: e.len,
                    summary: e,
                    full: None,
                });
                Ok(())
            })
        }
    }
}

fn same(a: &Rec, b: &Rec) -> bool {
    // Summaries do not carry the incoming state.
    let at = a.at.position == b.at.position
        && a.at.ip == b.at.ip
        && (a.full.is_none() || b.full.is_none() || a.at.state == b.at.state);
    at && a.len == b.len
        && a.summary == b.summary
        && (a.full.is_none() || b.full.is_none() || a.full == b.full)
}

fn start(base: u64) -> Checkpoint {
    Checkpoint {
        position: 0,
        ip: base,
        state: State::default(),
    }
}

fn whole(which: Visitor, p: Profile, native: &NativeDecoder, buf: &[u8], base: u64) -> Run {
    let mut cursor = start(base);
    let mut recs = Vec::new();
    let result = visit(which, p, native, buf, &mut cursor, true, &mut recs);
    Run {
        recs,
        result,
        cursor,
    }
}

/// Maximum instruction length, which bounds a request for more input.
fn max_len(p: Profile) -> usize {
    match p.target {
        Target::X86 => 15,
        _ => 4,
    }
}

pub fn check(p: Profile, buf: &[u8], base: u64, s: &mut Sink) {
    let native = match NativeDecoder::new(p) {
        Ok(n) => n,
        Err(e) => return s.fail("stream.setup", "native", format!("{e:?}")),
    };
    let fail = |s: &mut Sink, what: &str, detail: String| {
        s.fail(
            format!("stream.{what}"),
            what.to_string(),
            format!(
                "bytes {} base {base:#x} mode {}\n  {detail}",
                hex(buf),
                p.mode
            ),
        )
    };
    s.count("stream.sequences");
    s.add("stream.bytes", buf.len() as u64);
    // Reference: whole buffer, final.
    let reference = whole(Visitor::Full, p, &native, buf, base);
    s.add("stream.instructions", reference.recs.len() as u64);
    for which in [Visitor::Compact, Visitor::Records, Visitor::Summaries] {
        let other = whole(which, p, &native, buf, base);
        let same_recs = other.recs.len() == reference.recs.len()
            && other
                .recs
                .iter()
                .zip(&reference.recs)
                .all(|(a, b)| same(a, b));
        if !same_recs || other.result != reference.result || other.cursor != reference.cursor {
            fail(
                s,
                "visitor-mismatch",
                format!(
                    "{which:?}: {:?} at {:?} vs full {:?} at {:?} ({} vs {} records)",
                    other.result,
                    other.cursor,
                    reference.result,
                    reference.cursor,
                    other.recs.len(),
                    reference.recs.len()
                ),
            );
            return;
        }
    }
    // The Decoder iterator stops at the same fault.
    if let Ok(mut d) = varcha::Decoder::with_ip(p, buf, base) {
        let mut n = 0;
        let mut fault = None;
        for item in d.by_ref() {
            match item {
                Ok(_) => n += 1,
                Err(f) => fault = Some(f),
            }
        }
        let expect = reference.result.err().map(|e| varcha::Fault {
            at: reference.cursor,
            error: e,
        });
        if n != reference.recs.len() || fault != expect {
            fail(
                s,
                "decoder-iterator",
                format!("{n} then {fault:?}, expected {expect:?}"),
            );
        }
    }
    let ends: Vec<usize> = reference
        .recs
        .iter()
        .map(|r| r.at.position + r.len)
        .collect();
    let limit = max_len(p);
    for k in 0..=buf.len() {
        s.count("stream.splits");
        // Instruction index containing or starting at k.
        let containing = reference
            .recs
            .iter()
            .position(|r| r.at.position < k && k < r.at.position + r.len);
        for which in VISITORS {
            let mut recs = Vec::new();
            let mut cursor = start(base);
            let r = visit(which, p, &native, &buf[..k], &mut cursor, false, &mut recs);
            let m = recs.len();
            if m > reference.recs.len()
                || !recs.iter().zip(&reference.recs).all(|(a, b)| same(a, b))
            {
                fail(
                    s,
                    "nonfinal-records",
                    format!("{which:?} split {k}: {m} records differ"),
                );
                continue;
            }
            let expected_cursor = if m == 0 { 0 } else { ends[m - 1] };
            if cursor.position != expected_cursor {
                fail(
                    s,
                    "nonfinal-cursor",
                    format!(
                        "{which:?} split {k}: cursor {} expected {expected_cursor}",
                        cursor.position
                    ),
                );
                continue;
            }
            let have = k - cursor.position;
            match r {
                Ok(c) if c == m && cursor.position == k && k > 0 => {
                    s.count("stream.nonfinal-exact")
                }
                Err(Error::NeedMore(n)) => {
                    s.count("stream.need-more");
                    // The request must not overshoot the instruction.
                    let bound = reference
                        .recs
                        .get(m)
                        .filter(|r| r.at.position == cursor.position)
                        .map_or(limit, |r| r.len);
                    if n == 0 || have + n > bound.max(have + 1) {
                        fail(
                            s,
                            "need-more-bound",
                            format!(
                                "{which:?} split {k}: NeedMore({n}) with {have} bytes, instruction needs {bound}"
                            ),
                        );
                    }
                    if m < reference.recs.len()
                        && reference.recs[m].at.position == cursor.position
                        && have >= reference.recs[m].len
                    {
                        fail(
                            s,
                            "need-more-complete",
                            format!(
                                "{which:?} split {k}: NeedMore({n}) with complete instruction ({have} bytes)"
                            ),
                        );
                    }
                }
                Err(e) => {
                    // An early error must be the reference's error at that point.
                    if reference.result != Err(e) || reference.cursor.position != cursor.position {
                        fail(
                            s,
                            "nonfinal-error",
                            format!(
                                "{which:?} split {k}: {e:?} at {} but whole buffer gives {:?} at {}",
                                cursor.position, reference.result, reference.cursor.position
                            ),
                        );
                    } else {
                        s.count("stream.nonfinal-early-error");
                    }
                    continue;
                }
                Ok(c) => {
                    fail(
                        s,
                        "nonfinal-ok",
                        format!("{which:?} split {k}: Ok({c}) cursor {:?}", cursor.position),
                    );
                    continue;
                }
            }
            // Resume with the rest of the buffer as final input.
            let mut cursor2 = cursor;
            let r2 = visit(
                which,
                p,
                &native,
                &buf[cursor.position..],
                &mut cursor2,
                true,
                &mut recs,
            );
            let total_ok = recs.len() == reference.recs.len()
                && recs.iter().zip(&reference.recs).all(|(a, b)| same(a, b));
            let result_ok = match (r2, reference.result) {
                (Ok(_), Ok(_)) => true,
                (Err(a), Err(b)) => a == b,
                _ => false,
            };
            if !total_ok || !result_ok || cursor2 != reference.cursor {
                fail(
                    s,
                    "resume",
                    format!(
                        "{which:?} split {k}: resumed {:?} at {:?} with {} records, whole {:?} at {:?} with {}",
                        r2,
                        cursor2.position,
                        recs.len(),
                        reference.result,
                        reference.cursor.position,
                        reference.recs.len()
                    ),
                );
            }
        }
        // The prefix alone as final input.
        {
            let mut recs = Vec::new();
            let mut cursor = start(base);
            let r = visit(
                Visitor::Full,
                p,
                &native,
                &buf[..k],
                &mut cursor,
                true,
                &mut recs,
            );
            let mut ok = true;
            let mut diverged = false;
            for (n, rec) in recs.iter().enumerate() {
                match reference.recs.get(n) {
                    Some(want) if same(rec, want) => {}
                    Some(want) if want.at.position == rec.at.position && ends[n] > k => {
                        // A shorter complete instruction once the input is
                        // declared final (CONTRACT.md allows this). Later
                        // records follow from it and are not compared.
                        s.count("stream.final-prefix-redecode");
                        diverged = true;
                        break;
                    }
                    _ => ok = false,
                }
            }
            match r {
                _ if diverged => {}
                Ok(_) => {}
                Err(Error::Truncated) => s.count("stream.final-truncated"),
                Err(e) => {
                    if !(reference.result == Err(e) && reference.cursor.position == cursor.position)
                    {
                        // Invalid only because the remaining bytes are missing?
                        let crossing = containing
                            .is_some_and(|c| reference.recs[c].at.position == cursor.position);
                        if crossing {
                            s.count(format!("stream.final-prefix-error.{e:?}"));
                        } else {
                            ok = false;
                        }
                    }
                }
            }
            if !ok {
                fail(
                    s,
                    "final-prefix",
                    format!(
                        "split {k}: {r:?} at {} with {} records",
                        cursor.position,
                        recs.len()
                    ),
                );
            }
        }
        // checkpoint_at on the complete buffer.
        let got = varcha::checkpoint_at(p, buf, base, k, true);
        let boundary = k == 0 || ends.contains(&k);
        let expect: Result<Checkpoint, (Checkpoint, Error)> = if let Some(c) = containing {
            Err((reference.recs[c].at, Error::Alignment))
        } else if boundary && (k <= reference.cursor.position || reference.result.is_ok()) {
            if k == 0 {
                Ok(start(base))
            } else {
                let n = ends.iter().position(|&e| e == k).unwrap();
                let mut at = reference.recs[n].at;
                at.position = k;
                at.ip = p.next_ip(reference.recs[n].at.ip, reference.recs[n].summary.advance);
                // The outgoing state is the next record's incoming state.
                at.state = reference
                    .recs
                    .get(n + 1)
                    .map_or(reference.cursor.state, |r| r.at.state);
                Ok(at)
            }
        } else {
            Err((
                reference.cursor,
                reference.result.err().unwrap_or(Error::Alignment),
            ))
        };
        let got_cmp = got.map_err(|f| (f.at, f.error));
        if got_cmp != expect {
            fail(
                s,
                "checkpoint-at",
                format!("position {k}: {got_cmp:?} expected {expect:?}"),
            );
        }
    }
}
