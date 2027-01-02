//! How a file chooser's words are written for Windows: the button, the filters, the file extension.
//! Pure, tested everywhere; the dialogs helper uses it.

use crate::values::{FileFilter, FilterPattern};

/// A label with `_` before the letter of its key (the portals' way), with `&` before it (Windows'
/// way).
#[must_use]
pub fn button(label: &str) -> String {
    let mut text = String::with_capacity(label.len() + 1);
    let mut chars = label.chars().peekable();
    let mut marked = false;
    while let Some(c) = chars.next() {
        match c {
            '&' => text.push_str("&&"),
            '_' if chars.peek() == Some(&'_') => {
                chars.next();
                text.push('_');
            }
            '_' if !marked && chars.peek().is_some() => {
                marked = true;
                text.push('&');
            }
            '_' => {}
            other => text.push(other),
        }
    }
    text
}

/// A filter's patterns: `*.rdp;*.rdg`. A filter that names a media type shows every file, as Windows
/// has no media types; better too many than one missing.
#[must_use]
pub fn patterns(filter: &FileFilter) -> String {
    let globs: Option<Vec<&str>> = filter
        .patterns()
        .iter()
        .map(|pattern| match pattern {
            // `;` would end the pattern.
            FilterPattern::Glob(glob) if !glob.contains(';') => Some(glob.as_str()),
            FilterPattern::Glob(_) | FilterPattern::MediaType(_) => None,
        })
        .collect();
    match globs.as_deref() {
        None | Some([]) => "*.*".to_owned(),
        Some(globs) => globs.join(";"),
    }
}

/// The extension that a name typed without one gets when it is saved: the first filter's first, if it
/// is a plain one. Without the dot.
#[must_use]
pub fn default_extension(filters: &[FileFilter]) -> Option<&str> {
    match filters.first()?.patterns().first()? {
        FilterPattern::Glob(glob) => glob
            .strip_prefix("*.")
            .filter(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())),
        FilterPattern::MediaType(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::ValueError;

    #[test]
    fn a_button_keeps_its_key() {
        for (portal, windows) in [
            ("_Import", "&Import"),
            ("Save _As", "Save &As"),
            ("Open", "Open"),
            ("a__b", "a_b"),
            ("R&D _now", "R&&D &now"),
            ("_a_b", "&ab"),
            ("end_", "end"),
        ] {
            assert_eq!(button(portal), windows, "{portal}");
        }
    }

    #[test]
    fn filters_become_patterns() -> Result<(), ValueError> {
        let both = FileFilter::new(
            "Remote Desktop",
            vec![FilterPattern::glob("*.rdp")?, FilterPattern::glob("*.rdg")?],
        )?;
        assert_eq!(patterns(&both), "*.rdp;*.rdg");
        assert_eq!(default_extension(std::slice::from_ref(&both)), Some("rdp"));
        let typed = FileFilter::new("XML", vec![FilterPattern::media_type("text/xml")?])?;
        assert_eq!(patterns(&typed), "*.*");
        assert_eq!(default_extension(&[typed]), None);
        let all = FileFilter::new("All files", vec![FilterPattern::glob("*")?])?;
        assert_eq!(patterns(&all), "*");
        assert_eq!(default_extension(&[all]), None);
        assert_eq!(default_extension(&[]), None);
        Ok(())
    }
}
