//! What every crate does with an error's text.

use std::error::Error;

/// An error and each error that caused it, on one line. An error's own text
/// leaves its cause out, so that this says each once.
pub fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text.push_str(": ");
        text.push_str(&error.to_string());
        cause = error.source();
    }
    text
}
