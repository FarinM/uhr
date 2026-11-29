//! Where a recording is built before it is whole.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use tracing::warn;

/// Why a recording could not be built beside where it goes, or moved there.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{} already exists", .0.display())]
    OutputExists(PathBuf),
    /// The staging directory of a recording that did not finish.
    #[error(
        "{} exists, probably from a recording that did not finish. Remove it to record again",
        .0.display()
    )]
    Unfinished(PathBuf),
    #[error("{} is not a usable output directory", .0.display())]
    UnusableOutput(PathBuf),
    #[error("creating {}", .path.display())]
    Create { path: PathBuf, source: io::Error },
    /// The recording is whole, and stays where it was built.
    #[error("moving the recording from {} to {}", .staging.display(), .out.display())]
    Move {
        staging: PathBuf,
        out: PathBuf,
        source: io::Error,
    },
}

/// The directory a recording is built in: `<out>.partial`, beside where the
/// recording goes, so that one rename moves it into place. Dropped before
/// that, it is removed with all it holds: a recording that failed must not
/// stand in the way of the next.
#[derive(Debug)]
pub struct Staging {
    path: PathBuf,
    out: PathBuf,
    kept: bool,
}

impl Staging {
    /// For a recording to `out`, which must not exist.
    pub fn create(out: &Path) -> Result<Self, Error> {
        if out.exists() {
            return Err(Error::OutputExists(out.to_owned()));
        }
        let Some(name) = out.file_name() else {
            return Err(Error::UnusableOutput(out.to_owned()));
        };
        let mut partial = name.to_owned();
        partial.push(".partial");
        let path = out.with_file_name(partial);
        let create = |path: &Path| {
            let path = path.to_owned();
            move |source| Error::Create { path, source }
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(create(parent))?;
        }
        // Exclusive, so two recordings to the same output can't share it.
        match fs::create_dir(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::Unfinished(path));
            }
            result => result.map_err(create(&path))?,
        }
        Ok(Self {
            path,
            out: out.to_owned(),
            kept: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Leaves it and what it holds, to be looked into.
    pub fn keep(mut self) {
        self.kept = true;
    }

    /// Moves it to where the recording goes.
    pub fn commit(mut self) -> Result<(), Error> {
        self.kept = true;
        fs::rename(&self.path, &self.out).map_err(|source| Error::Move {
            staging: self.path.clone(),
            out: self.out.clone(),
            source,
        })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.kept
            && let Err(error) = fs::remove_dir_all(&self.path)
        {
            warn!(%error, "removing {}", self.path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_removed_unless_kept_or_moved_into_place() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("rec");
        let partial = dir.path().join("rec.partial");

        let staging = Staging::create(&out).unwrap();
        assert_eq!(staging.path(), partial);
        fs::write(partial.join("data"), "half").unwrap();
        drop(staging);
        assert!(!partial.exists());

        Staging::create(&out).unwrap().keep();
        assert!(partial.exists());
        assert!(matches!(Staging::create(&out), Err(Error::Unfinished(path)) if path == partial));
        fs::remove_dir(&partial).unwrap();

        let staging = Staging::create(&out).unwrap();
        fs::write(partial.join("data"), "whole").unwrap();
        staging.commit().unwrap();
        assert!(!partial.exists());
        assert_eq!(fs::read_to_string(out.join("data")).unwrap(), "whole");
        assert!(matches!(Staging::create(&out), Err(Error::OutputExists(path)) if path == out));
    }

    #[test]
    fn makes_the_directories_above_it() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("deep/down/rec");
        let staging = Staging::create(&out).unwrap();
        assert!(staging.path().is_dir());
        let unnamed = Staging::create(&dir.path().join("missing/.."));
        assert!(matches!(unnamed, Err(Error::UnusableOutput(_))));
    }
}
