//! Sampling profile of compact reads over one stream. A worker thread reads
//! the stream in a loop while this thread suspends it at short intervals
//! and records its instruction pointer. The output lists sampled addresses
//! relative to the image base with their counts, for `llvm-symbolizer`.
//!
//! Usage: sample DIR STREAM SECONDS OUT.csv [farm]
//! Start the process on two cores, for example `start /high /affinity 0x22`:
//! the worker pins itself to the lower one and the sampler to the higher
//! one. Samples land where the worker resumes, so the cost of a
//! mispredicted branch appears at the first instructions of its target.
use std::collections::HashMap;
use std::ffi::c_void;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use varcha_a64_c5::{BASE, FULL};
use varcha_arm::CompactDecoder;
use varcha_core::State;

#[repr(C, align(16))]
struct Context([u8; 1232]);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
    fn DuplicateHandle(
        sp: *mut c_void,
        h: *mut c_void,
        tp: *mut c_void,
        out: *mut *mut c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn SuspendThread(h: *mut c_void) -> u32;
    fn ResumeThread(h: *mut c_void) -> u32;
    fn GetThreadContext(h: *mut c_void, c: *mut Context) -> i32;
    fn SetThreadAffinityMask(h: *mut c_void, mask: usize) -> usize;
    fn GetProcessAffinityMask(p: *mut c_void, process: *mut usize, system: *mut usize) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
}

static STOP: AtomicBool = AtomicBool::new(false);
static HANDLE: AtomicUsize = AtomicUsize::new(0);

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let name = args[2].clone();
    let seconds: f64 = args[3].parse().unwrap();
    let out = args[4].clone();
    let farm = args.get(5).is_some_and(|a| a == "farm");
    let (mut process, mut system) = (0usize, 0usize);
    // SAFETY: two valid out-pointers for the current process.
    unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) };
    assert!(process.count_ones() >= 2, "start the sampler on two cores");
    let low = 1usize << process.trailing_zeros();
    let high = 1usize << (usize::BITS - 1 - process.leading_zeros());
    let bytes = std::fs::read(dir.join(format!("{name}.bin")))
        .or_else(|_| std::fs::read(dir.join(format!("{name}.raw"))))
        .unwrap();
    // Keep the words that Varcha accepts.
    let d = CompactDecoder::new(FULL).unwrap();
    let words: Vec<u8> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|w| d.read(&w[..], BASE, State::default(), true).is_ok())
        .flatten()
        .copied()
        .collect();
    let worker = std::thread::spawn(move || {
        let mut h = std::ptr::null_mut();
        // SAFETY: duplicate this thread's pseudo handle into a real one.
        unsafe {
            SetThreadAffinityMask(GetCurrentThread(), low);
            DuplicateHandle(
                GetCurrentProcess(),
                GetCurrentThread(),
                GetCurrentProcess(),
                &mut h,
                0,
                0,
                2,
            );
        }
        HANDLE.store(h as usize, Ordering::SeqCst);
        let d = CompactDecoder::new(FULL).unwrap();
        let mut passes = 0u64;
        while !STOP.load(Ordering::Relaxed) {
            if farm {
                let mut fd = fARM64::Decoder::new(&words, BASE, fARM64::DecoderOptions::NONE);
                let mut i = fARM64::Instruction::default();
                while fd.can_decode() {
                    fd.decode_into(&mut i);
                    black_box(&i);
                }
            } else {
                let mut at = 0;
                while at < words.len() {
                    let (v, _) = d
                        .read(&words[at..], BASE + at as u64, State::default(), true)
                        .unwrap();
                    at += v.len();
                    black_box(&v);
                }
            }
            passes += 1;
        }
        passes
    });
    while HANDLE.load(Ordering::SeqCst) == 0 {
        std::thread::yield_now();
    }
    let h = HANDLE.load(Ordering::SeqCst) as *mut c_void;
    // SAFETY: pin the sampler apart from the worker.
    unsafe { SetThreadAffinityMask(GetCurrentThread(), high) };
    // SAFETY: the null name yields this executable's base address.
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    let mut counts: HashMap<u64, u64> = HashMap::new();
    let mut ctx = Box::new(Context([0; 1232]));
    let start = Instant::now();
    let mut n = 0u64;
    while start.elapsed().as_secs_f64() < seconds {
        let spin = Instant::now();
        while spin.elapsed() < Duration::from_micros(37) {}
        ctx.0[0x30..0x34].copy_from_slice(&0x0010_0001u32.to_le_bytes());
        // SAFETY: a valid thread handle and an aligned CONTEXT.
        let rip = unsafe {
            if SuspendThread(h) == u32::MAX {
                break;
            }
            let ok = GetThreadContext(h, &mut *ctx);
            ResumeThread(h);
            if ok == 0 {
                continue;
            }
            u64::from_le_bytes(ctx.0[0xf8..0x100].try_into().unwrap())
        };
        *counts.entry(rip.wrapping_sub(base)).or_default() += 1;
        n += 1;
    }
    STOP.store(true, Ordering::SeqCst);
    let passes = worker.join().unwrap();
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1));
    let mut text = String::from("rva,count\n");
    for (rva, c) in rows {
        text += &format!("0x{rva:x},{c}\n");
    }
    std::fs::write(out, text).unwrap();
    println!("{n} samples, {passes} passes");
}
