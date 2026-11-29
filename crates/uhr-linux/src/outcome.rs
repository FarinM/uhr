//! What became of a collector that a recording runs only where asked to.

/// Whether a collector ran: it was not asked to, it failed, or it ran.
#[derive(Debug)]
pub(crate) enum Outcome<T, E> {
    NotAsked,
    Failed(E),
    Ran(T),
}

impl<T, E> Outcome<T, E> {
    /// What `run` did, if `asked`.
    pub(crate) fn of(asked: bool, run: impl FnOnce() -> Result<T, E>) -> Self {
        match asked {
            true => run().into(),
            false => Self::NotAsked,
        }
    }

    pub(crate) fn ran(&self) -> Option<&T> {
        match self {
            Self::Ran(ran) => Some(ran),
            Self::NotAsked | Self::Failed(_) => None,
        }
    }

    pub(crate) fn ran_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Ran(ran) => Some(ran),
            Self::NotAsked | Self::Failed(_) => None,
        }
    }

    pub(crate) fn map<U>(self, with: impl FnOnce(T) -> U) -> Outcome<U, E> {
        self.and_then(|ran| Ok(with(ran)))
    }

    /// What ran goes on with `next`, which can fail too.
    pub(crate) fn and_then<U>(self, next: impl FnOnce(T) -> Result<U, E>) -> Outcome<U, E> {
        match self {
            Self::Ran(ran) => next(ran).into(),
            Self::Failed(error) => Outcome::Failed(error),
            Self::NotAsked => Outcome::NotAsked,
        }
    }
}

impl<T, E> From<Result<T, E>> for Outcome<T, E> {
    fn from(result: Result<T, E>) -> Self {
        match result {
            Ok(ran) => Self::Ran(ran),
            Err(error) => Self::Failed(error),
        }
    }
}
