use std::io;
use std::mem::MaybeUninit;
use std::ptr;

use uhr_core::interrupts::Interrupts;
#[cfg(target_os = "linux")]
use uhr_linux::clock::monotonic_ns;
#[cfg(target_os = "macos")]
use uhr_macos::monotonic_ns;

/// A signal handler can only reach statics.
pub static INTERRUPTS: Interrupts = Interrupts::new(monotonic_ns);

const SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// Sends SIGINT and SIGTERM to `INTERRUPTS` until dropped, which brings back
/// how the process handled them before. Handlers rather than SIG_IGN,
/// because ignored signals stay ignored in a target after exec.
pub struct Handlers {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

extern "C" fn interrupt(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // kill, sigqueue and tgkill give codes up to 0 on Linux, while macOS uses
    // 0 or positive SI_USER/SI_QUEUE constants for user-sent signals.
    // SAFETY: with SA_SIGINFO, the kernel passes a valid siginfo.
    let code = unsafe { (*info).si_code };
    #[cfg(target_os = "macos")]
    let sent = {
        const SI_USER: libc::c_int = 0x10001;
        const SI_QUEUE: libc::c_int = 0x10002;
        code <= 0 || code == SI_USER || code == SI_QUEUE
    };
    #[cfg(not(target_os = "macos"))]
    let sent = code <= 0;
    if sent {
        INTERRUPTS.interrupt_sent(signal);
    } else {
        INTERRUPTS.interrupt();
    }
}

impl Handlers {
    pub fn install() -> io::Result<Self> {
        let mut handlers = Self {
            previous: Vec::new(),
        };
        for signal in SIGNALS {
            // SAFETY: a zeroed sigaction is valid, and the fields set make it
            // a handler that gets the sender and restarts interrupted system
            // calls.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = interrupt
                as extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)
                as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
            let mut previous = MaybeUninit::uninit();
            // SAFETY: both pointers are valid for the call.
            if unsafe { libc::sigaction(signal, &action, previous.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: sigaction succeeded, so it wrote `previous`.
            handlers
                .previous
                .push((signal, unsafe { previous.assume_init() }));
        }
        Ok(handlers)
    }
}

impl Drop for Handlers {
    fn drop(&mut self) {
        for (signal, previous) in self.previous.drain(..).rev() {
            // SAFETY: `previous` is what sigaction returned for `signal`.
            unsafe { libc::sigaction(signal, &previous, ptr::null_mut()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handler_of(signal: libc::c_int) -> libc::sighandler_t {
        let mut current = MaybeUninit::uninit();
        // SAFETY: a null new action only reads the current one.
        assert_eq!(
            unsafe { libc::sigaction(signal, ptr::null(), current.as_mut_ptr()) },
            0
        );
        // SAFETY: sigaction succeeded.
        unsafe { current.assume_init() }.sa_sigaction
    }

    #[test]
    fn brings_back_the_earlier_handling() {
        let before = SIGNALS.map(handler_of);
        let handlers = Handlers::install().unwrap();
        assert!(SIGNALS.iter().all(|&s| handler_of(s) != libc::SIG_DFL));
        drop(handlers);
        assert_eq!(SIGNALS.map(handler_of), before);
    }
}
