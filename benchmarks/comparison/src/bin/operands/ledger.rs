//! Reader for backends/x86/DIFFERENCES.psv, the single reviewed list of
//! remaining x86 decoder differences from XED, iced and LLVM. Each row
//! gives per-mode counts. A client tallies its own categories and calls
//! `check` so that a new, missing or changed category fails the run.
use std::collections::BTreeMap;

pub struct Row {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub counts: [usize; 3],
}

pub fn read(path: &std::path::Path) -> Vec<Row> {
    let text = std::fs::read_to_string(path).expect("read DIFFERENCES.psv");
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<_> = line.split('|').collect();
        assert_eq!(f.len(), 11, "ledger columns: {line}");
        let counts: Vec<usize> = f[3].split('/').map(|n| n.parse().unwrap()).collect();
        rows.push(Row {
            id: f[0].into(),
            source: f[1].into(),
            kind: f[2].into(),
            counts: counts.try_into().expect("three mode counts"),
        });
    }
    rows
}

/// The ledger path relative to this crate.
pub fn default_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../backends/x86/DIFFERENCES.psv")
}

fn slot(mode: u32) -> usize {
    match mode {
        16 => 0,
        32 => 1,
        _ => 2,
    }
}

#[derive(Default)]
pub struct Tally(pub BTreeMap<String, [usize; 3]>);

impl Tally {
    pub fn add(&mut self, id: &str, mode: u32) {
        self.0.entry(id.to_string()).or_default()[slot(mode)] += 1;
    }
    /// Compare with the ledger rows of one source. Returns the number of mismatches.
    pub fn check(&self, rows: &[Row], source: &str) -> usize {
        let mut bad = 0;
        let expected: BTreeMap<_, _> = rows
            .iter()
            .filter(|r| r.source == source)
            .map(|r| (r.id.clone(), r.counts))
            .collect();
        for (id, counts) in &self.0 {
            match expected.get(id) {
                Some(e) if e == counts => {}
                Some(e) => {
                    bad += 1;
                    println!("ledger {source} {id}: expected {e:?}, found {counts:?}");
                }
                None => {
                    bad += 1;
                    println!("ledger {source} {id}: missing row, found {counts:?}");
                }
            }
        }
        for (id, e) in &expected {
            if !self.0.contains_key(id) && *e != [0, 0, 0] {
                bad += 1;
                println!("ledger {source} {id}: expected {e:?}, found none");
            }
        }
        bad
    }
}
