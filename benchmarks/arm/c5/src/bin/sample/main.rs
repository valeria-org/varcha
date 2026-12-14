//! Sampling profile of compact reads over one stream; see `windows.rs`.
//! The sampler suspends the worker thread with Win32 calls. On Linux use
//! `perf record` on the `c5` benchmark instead.
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() {
    windows::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("sample needs Win32 thread suspension; on Linux use `perf record` with `c5`");
    std::process::exit(2);
}
