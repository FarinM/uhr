//! What needs root.

use std::path::Path;
use std::process::{Command, Output};

use super::UHR;

fn sudo(args: &[&str]) -> Output {
    Command::new("sudo").arg("-n").args(args).output().unwrap()
}

/// Runs uhr as root through sudo, where `require::root` found it can, and
/// gives the recording back to this user.
pub fn uhr_as_root(args: &[&str], recording: &Path) {
    let mut command = vec![UHR];
    command.extend(args);
    as_root(&command, recording);
}

/// Runs `command` as root, as `uhr_as_root` runs uhr.
pub fn as_root(command: &[&str], recording: &Path) {
    let ran = sudo(command);
    give_back(recording);
    assert!(
        ran.status.success(),
        "sudo {command:?} failed:\n{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// Gives a recording root made, and the directory it is in, back to this
/// user. To do whatever the recording came to, before a test fails over it:
/// one that did not finish leaves files beside it that a later run could
/// not remove.
pub fn give_back(recording: &Path) {
    let owner = format!("{}:{}", unsafe { libc::getuid() }, unsafe {
        libc::getgid()
    });
    let dir = recording.parent().unwrap().to_str().unwrap();
    assert!(sudo(&["chown", "-R", &owner, dir]).status.success());
}
