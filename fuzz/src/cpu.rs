//! CPU-time accounting through the Win32 API. Campaign CPU time is the sum
//! of the worker threads' user+kernel time and the llvm-mc children's.
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Output};

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn seconds(self) -> f64 {
        ((u64::from(self.high) << 32) | u64::from(self.low)) as f64 * 1e-7
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> *mut c_void;
    fn GetThreadTimes(
        h: *mut c_void,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn GetProcessTimes(
        h: *mut c_void,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
}

/// User plus kernel seconds of the calling thread.
pub fn thread_seconds() -> f64 {
    let (mut c, mut e, mut k, mut u) = Default::default();
    let ok = unsafe { GetThreadTimes(GetCurrentThread(), &mut c, &mut e, &mut k, &mut u) };
    if ok == 0 {
        0.0
    } else {
        k.seconds() + u.seconds()
    }
}

fn process_seconds(h: *mut c_void) -> f64 {
    let (mut c, mut e, mut k, mut u) = Default::default();
    let ok = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) };
    if ok == 0 {
        0.0
    } else {
        k.seconds() + u.seconds()
    }
}

/// Collect stderr, wait, and report the child's own CPU seconds.
/// The caller must have redirected stdout away from a pipe.
pub fn wait_child(mut child: Child) -> Result<(Output, f64), String> {
    let mut stderr = Vec::new();
    if let Some(mut e) = child.stderr.take() {
        e.read_to_end(&mut stderr).map_err(|e| e.to_string())?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let seconds = process_seconds(child.as_raw_handle() as *mut c_void);
    Ok((
        Output {
            status,
            stdout: Vec::new(),
            stderr,
        },
        seconds,
    ))
}
