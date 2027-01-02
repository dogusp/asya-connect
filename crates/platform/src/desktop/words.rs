//! How a file chooser's words are written for macOS. Pure, tested everywhere.

use crate::values::{FileFilter, FilterPattern};

/// A label without the `_` that marks a key: macOS has none.
pub(super) fn button(label: &str) -> String {
    let mut text = String::with_capacity(label.len());
    let mut chars = label.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '_' {
            text.push(c);
        } else if chars.peek() == Some(&'_') {
            chars.next();
            text.push('_');
        }
    }
    text
}

/// The file extensions of all filters together; `None` shows every file. macOS's panel has no list to
/// pick a filter from, and a filter that is more than an extension cannot be said, so then nothing is
/// hidden: better too many files than one missing.
pub(super) fn extensions(filters: &[FileFilter]) -> Option<Vec<&str>> {
    let mut found = Vec::new();
    for pattern in filters.iter().flat_map(FileFilter::patterns) {
        let FilterPattern::Glob(glob) = pattern else {
            return None;
        };
        let extension = glob
            .strip_prefix("*.")
            .filter(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric()))?;
        if !found.contains(&extension) {
            found.push(extension);
        }
    }
    (!found.is_empty()).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::ValueError;

    #[test]
    fn a_button_has_no_key() {
        assert_eq!(button("_Import"), "Import");
        assert_eq!(button("a__b _c_"), "a_b c");
    }

    #[test]
    fn filters_become_extensions_or_everything() -> Result<(), ValueError> {
        let filter = |patterns: &[&str]| {
            let patterns: Result<Vec<_>, _> =
                patterns.iter().map(|p| FilterPattern::glob(*p)).collect();
            FileFilter::new("Files", patterns?)
        };
        let some = [filter(&["*.rdp", "*.rdg"])?, filter(&["*.rdp", "*.csv"])?];
        assert_eq!(extensions(&some), Some(vec!["rdp", "rdg", "csv"]));
        assert_eq!(extensions(&[filter(&["*.rdp"])?, filter(&["*"])?]), None);
        assert_eq!(extensions(&[filter(&["*.tar.gz"])?]), None);
        assert_eq!(extensions(&[]), None);
        Ok(())
    }
}
