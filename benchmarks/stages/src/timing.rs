use std::{hint::black_box, time::Instant};

#[cfg(windows)]
fn cycles() -> Option<u64> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn QueryThreadCycleTime(handle: *mut std::ffi::c_void, cycles: *mut u64) -> i32;
    }
    let mut counter = 0;
    // The pseudo-handle is local to this thread and never saved.
    // The output pointer is aligned and lives for the full OS call.
    let ok = unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut counter) };
    (ok != 0).then_some(counter)
}
#[cfg(not(windows))]
fn cycles() -> Option<u64> {
    None
}

pub fn hash(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

pub struct Suite<'a> {
    pub stream: &'a str,
    pub profile: &'a str,
    pub bytes: &'a [u8],
    pub units: usize,
    pub available: usize,
    pub rounds: usize,
    pub target: usize,
}

impl Suite<'_> {
    pub fn measure<T: Copy>(&self, stages: &[(T, &str)], mut walk: impl FnMut(T) -> u64) {
        let n = self.units;
        let repeats = self.target.div_ceil(n);
        let fingerprint = hash(self.bytes);
        let checks: Vec<_> = stages.iter().map(|(stage, _)| walk(*stage)).collect();
        for round in 0..self.rounds {
            for order in 0..stages.len() {
                let turn = if round % 2 == 0 {
                    order
                } else {
                    stages.len() - 1 - order
                };
                let index = (round / 2 + turn) % stages.len();
                let (stage, name) = stages[index];
                let mut sum = 0u64;
                let before = cycles();
                let start = Instant::now();
                for _ in 0..repeats {
                    sum = sum.wrapping_add(black_box(walk(stage)));
                }
                let elapsed = start.elapsed().as_nanos();
                let ticks = before.zip(cycles()).map(|(a, b)| b - a);
                assert_eq!(sum, checks[index].wrapping_mul(repeats as u64), "{name}");
                let total = n * repeats;
                println!(
                    "{},{},{fingerprint:016x},{},{n},{},{name},{round},{order},{repeats},{total},{elapsed},{},{:.6},{:016x}",
                    self.stream,
                    self.profile,
                    self.bytes.len(),
                    self.available,
                    ticks.map_or(String::new(), |v| v.to_string()),
                    elapsed as f64 / total as f64,
                    checks[index]
                );
            }
        }
    }
}
