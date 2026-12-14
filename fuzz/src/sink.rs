//! Per-worker accumulation of counts, unexplained findings and pending
//! assembler work.
use std::collections::BTreeMap;

/// An unexplained result. Every finding is a campaign failure.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Stable category key, e.g. `diff.iced.unexplained` or `panic`.
    pub key: String,
    /// Short deduplication signature within the key (mnemonic, opcode...).
    pub signature: String,
    /// Human-readable evidence.
    pub detail: String,
}

/// A listing waiting for a batched llvm-mc run.
#[derive(Clone, Debug)]
pub struct AsmItem {
    pub bytes: Vec<u8>,
    /// The case address (listings are decoded at a fixed address).
    #[allow(dead_code)]
    pub ip: u64,
    pub syntax: varcha::Syntax,
    pub case_seed: u64,
    pub generator: &'static str,
}

/// An A64 word Varcha accepts and LLVM-C rejects, waiting for a batched
/// `llvm-mc -disassemble` run that distinguishes LLVM's SoftFail
/// ("potentially undefined instruction encoding") from an unknown word.
#[derive(Clone, Debug)]
pub struct SoftItem {
    pub bytes: Vec<u8>,
    pub ip: u64,
    pub signature: String,
    pub detail: String,
    pub case_seed: u64,
    pub generator: &'static str,
}

#[derive(Default)]
pub struct Sink {
    pub counts: BTreeMap<String, u64>,
    pub findings: Vec<Finding>,
    pub asm: Vec<AsmItem>,
    pub softfail: Vec<SoftItem>,
}

impl Sink {
    pub fn count(&mut self, key: impl AsRef<str>) {
        self.add(key, 1);
    }
    pub fn add(&mut self, key: impl AsRef<str>, n: u64) {
        let key = key.as_ref();
        if let Some(v) = self.counts.get_mut(key) {
            *v += n;
        } else {
            self.counts.insert(key.to_string(), n);
        }
    }
    pub fn fail(&mut self, key: impl Into<String>, signature: impl Into<String>, detail: impl Into<String>) {
        let key = key.into();
        self.count(format!("FAIL.{key}"));
        self.findings.push(Finding {
            key,
            signature: signature.into(),
            detail: detail.into(),
        });
    }
    pub fn merge_counts(&mut self, other: &BTreeMap<String, u64>) {
        for (k, v) in other {
            self.add(k, *v);
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
