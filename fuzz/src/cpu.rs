//! CPU-time accounting. Campaign CPU time is the sum of the worker threads'
//! user+kernel time and the llvm-mc children's. Windows reads both through
//! GetThreadTimes and GetProcessTimes. Linux reads the calling thread's CPU
//! clock and the resource usage that `wait4` returns for each child.
use std::io::Read;
use std::process::{Child, Output};

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, ExitStatus};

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

    /// Wait for the child, then read its times through the process
    /// handle, which stays valid until `Child` is dropped.
    pub fn wait(child: &mut Child) -> Result<(ExitStatus, f64), String> {
        let status = child.wait().map_err(|e| e.to_string())?;
        let seconds = process_seconds(child.as_raw_handle() as *mut c_void);
        Ok((status, seconds))
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::c_long;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, ExitStatus};

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Timespec {
        sec: c_long,
        nsec: c_long,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Timeval {
        sec: c_long,
        usec: c_long,
    }

    impl Timeval {
        fn seconds(self) -> f64 {
            self.sec as f64 + self.usec as f64 * 1e-6
        }
    }

    /// `struct rusage`: user and system time, then 14 `long` counters.
    #[repr(C)]
    #[derive(Default)]
    struct Rusage {
        user: Timeval,
        system: Timeval,
        counters: [c_long; 14],
    }

    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

    unsafe extern "C" {
        fn clock_gettime(clock: i32, t: *mut Timespec) -> i32;
        fn wait4(pid: i32, status: *mut i32, options: i32, usage: *mut Rusage) -> i32;
    }

    pub fn thread_seconds() -> f64 {
        let mut t = Timespec::default();
        let ok = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut t) };
        if ok != 0 {
            0.0
        } else {
            t.sec as f64 + t.nsec as f64 * 1e-9
        }
    }

    /// Reap the child with `wait4`, which returns the child's own user and
    /// system time. `Child` is not waited on afterwards; dropping it only
    /// closes its remaining pipes.
    pub fn wait(child: &mut Child) -> Result<(ExitStatus, f64), String> {
        let pid = i32::try_from(child.id()).map_err(|e| e.to_string())?;
        let mut status = 0i32;
        let mut usage = Rusage::default();
        loop {
            let r = unsafe { wait4(pid, &mut status, 0, &mut usage) };
            if r == pid {
                break;
            }
            let e = std::io::Error::last_os_error();
            if r == -1 && e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("wait4 for llvm-mc: {e}"));
        }
        Ok((
            ExitStatus::from_raw(status),
            usage.user.seconds() + usage.system.seconds(),
        ))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("varcha-fuzz supports Windows and Linux");

/// User plus kernel seconds of the calling thread.
pub fn thread_seconds() -> f64 {
    sys::thread_seconds()
}

/// Collect stderr, wait, and report the child's own CPU seconds.
/// The caller must have redirected stdout away from a pipe.
pub fn wait_child(mut child: Child) -> Result<(Output, f64), String> {
    let mut stderr = Vec::new();
    if let Some(mut e) = child.stderr.take() {
        e.read_to_end(&mut stderr).map_err(|e| e.to_string())?;
    }
    let (status, seconds) = sys::wait(&mut child)?;
    Ok((
        Output {
            status,
            stdout: Vec::new(),
            stderr,
        },
        seconds,
    ))
}
