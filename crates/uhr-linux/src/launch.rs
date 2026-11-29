use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

/// Why a target could not be started.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("starting {program}")]
    Spawn {
        program: String,
        #[source]
        source: io::Error,
    },
}

/// A target started but held before it runs any of its own code, so
/// collectors can attach to it first. Dropping it without releasing it ends
/// the target without running it.
pub(crate) struct Held {
    pid: u32,
    program: String,
    release: OwnedFd,
    started: mpsc::Receiver<io::Result<Child>>,
    starter: Starter,
}

/// The thread that started a target. The kernel sends a target's
/// parent-death signal when that thread exits, not when uhr does, so it
/// lives until the target is reaped.
struct Starter {
    done: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Starter {
    fn drop(&mut self) {
        self.done.take();
        if let Some(Err(panic)) = self.thread.take().map(JoinHandle::join)
            // A second panic while one unwinds would abort.
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

/// A target that runs, and the thread that started it. Reap the target
/// before dropping this.
pub(crate) struct Launched {
    pub(crate) child: Child,
    _starter: Starter,
}

impl Held {
    /// Starts `command` with `environment` added to uhr's own.
    pub(crate) fn spawn(
        command: &[String],
        environment: &[(&str, OsString)],
    ) -> Result<Self, Error> {
        let program = command[0].clone();
        let error = |source| Error::Spawn {
            program: program.clone(),
            source,
        };
        let (pid_read, pid_write) = pipe_with(PipeFlags::CLOEXEC).map_err(|e| error(e.into()))?;
        let (go_read, go_write) = pipe_with(PipeFlags::CLOEXEC).map_err(|e| error(e.into()))?;
        let go_write_fd = go_write.as_raw_fd();
        let mut target = Command::new(&program);
        target.args(&command[1..]).envs(environment.iter().cloned());
        let hold = move || {
            // The child's copy of the release end would keep it waiting
            // even after uhr is gone.
            // SAFETY: the child owns its copy of the fd, and nothing in the
            // child uses it.
            unsafe { rustix::io::close(go_write_fd) };
            let pid = rustix::process::getpid().as_raw_pid() as u32;
            rustix::io::write(&pid_write, &pid.to_ne_bytes())?;
            let mut go = [0];
            match rustix::io::read(&go_read, &mut go)? {
                1 => Ok(()),
                _ => Err(Errno::CANCELED.into()),
            }
        };
        // SAFETY: `hold` runs between fork and exec, so it only makes system
        // calls, which are async-signal-safe.
        unsafe { target.pre_exec(hold) };
        let (started_send, started) = mpsc::channel();
        let (done, until_done) = mpsc::channel::<()>();
        // spawn returns only once the child has exec'd, which it does only
        // when released.
        let thread = thread::spawn(move || {
            let child = target.spawn();
            let runs = child.is_ok();
            if started_send.send(child).is_ok() && runs {
                let _ = until_done.recv();
            }
        });
        let starter = Starter {
            done: Some(done),
            thread: Some(thread),
        };
        let mut pid = [0; 4];
        if let Err(read) = File::from(pid_read).read_exact(&mut pid) {
            let source = match started.recv() {
                Ok(Err(spawn)) => spawn,
                _ => read,
            };
            return Err(error(source));
        }
        Ok(Self {
            pid: u32::from_ne_bytes(pid),
            program,
            release: go_write,
            started,
            starter,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Lets the target run.
    pub(crate) fn release(self) -> Result<Launched, Error> {
        let Held {
            program,
            release,
            started,
            starter,
            ..
        } = self;
        let error = |source| Error::Spawn {
            program: program.clone(),
            source,
        };
        let released = rustix::io::write(&release, &[1]);
        // Closed, the target ends even if the write failed, so the starter
        // can end too.
        drop(release);
        released.map_err(|e| error(e.into()))?;
        let child = started
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("the thread starting the target ended")))
            .map_err(error)?;
        Ok(Launched {
            child,
            _starter: starter,
        })
    }
}

/// A running process uhr did not start, by a pidfd, which unlike its pid
/// can't come to mean another process.
pub(crate) struct Process(OwnedFd);

impl Process {
    pub(crate) fn open(pid: u32) -> io::Result<Self> {
        let pid = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(Errno::SRCH)?;
        Ok(Self(pidfd_open(pid, PidfdFlags::empty())?))
    }

    pub(crate) fn exited(&self) -> io::Result<bool> {
        // A pidfd is readable once its process has exited.
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default()))?;
        Ok(fds[0].revents().contains(PollFlags::IN))
    }
}
