use std::collections::HashMap;
use std::hash::Hash;
use std::ops::Deref;

/// The rows of a table that holds each row once, as the frames and the
/// stacks: a row's id is its place among them.
#[derive(Debug, Clone)]
pub struct Interner<T> {
    rows: Vec<T>,
    ids: HashMap<T, u32>,
}

impl<T> Default for Interner<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            ids: HashMap::new(),
        }
    }
}

impl<T: Clone + Eq + Hash> Interner<T> {
    /// The id of `row`, which is added if it is new.
    pub fn intern(&mut self, row: T) -> u32 {
        *self.ids.entry(row).or_insert_with_key(|row| {
            self.rows.push(row.clone());
            self.rows.len() as u32 - 1
        })
    }
}

impl<T> Interner<T> {
    pub fn into_rows(self) -> Vec<T> {
        self.rows
    }
}

impl<T> Deref for Interner<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_a_row_the_id_it_was_first_added_with() {
        let mut names = Interner::default();
        assert_eq!(names.intern("main"), 0);
        assert_eq!(names.intern("parse"), 1);
        assert_eq!(names.intern("main"), 0);
        assert_eq!(names[1], "parse");
        assert_eq!(names.into_rows(), ["main", "parse"]);
    }
}
