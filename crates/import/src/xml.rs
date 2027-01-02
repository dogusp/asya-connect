//! A bounded XML reader for mRemoteNG and Remote Desktop Manager files: the document becomes a
//! small tree of elements, or a typed error.
//!
//! Nothing outside the document is ever reached and nothing grows without bound. A document
//! type declaration is refused outright, so no entity can be declared, expanded ("billion
//! laughs") or fetched (XXE); the only references read are XML's five predefined entities and
//! character references. Depth, element count, attributes (per element and together), value
//! lengths and the bytes the whole tree takes (`Used::take`) are capped by [`crate::limits`].
//! Values hold whatever characters the file has, as data; the readers check each one with the model's types.
//!
//! The tree borrows from the document wherever a value stands in it as it is ([`Piece`]), so it
//! is not a second copy of the file, and a value that had to be copied (a reference in it, line
//! ends made one) is wiped when it is dropped or outgrown: a Remote Desktop Manager file can hold
//! passwords in clear text.

use std::borrow::Cow;
use std::collections::HashSet;

use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use crate::error::{ImportError, XmlProblem};
use crate::limits::{
    MAX_FILE_BYTES, MAX_VALUE_BYTES, MAX_XML_ATTRIBUTES, MAX_XML_DEPTH, MAX_XML_ELEMENTS,
    MAX_XML_TOTAL_ATTRIBUTES, MAX_XML_TREE_BYTES,
};
use crate::text::{Piece, within};

/// One element: its local name (no namespace prefix), its attributes in order, its children
/// and its text (the character data directly inside it, joined).
#[derive(Debug, Default)]
pub(crate) struct Element<'t> {
    /// The local name.
    pub(crate) name: Cow<'t, str>,
    attributes: Vec<(Cow<'t, str>, Piece<'t>)>,
    /// The child elements, in order.
    pub(crate) children: Vec<Element<'t>>,
    text: Piece<'t>,
}

impl Element<'_> {
    /// The value of the attribute named `key` exactly (with its prefix, if it has one).
    pub(crate) fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| &**v)
    }

    /// The text directly inside.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

/// What an allocation costs beside what is in it.
const ALLOCATION: usize = 16;

/// What the whole document has used of its bounds.
#[derive(Default)]
struct Used {
    elements: usize,
    attributes: usize,
    bytes: usize,
}

impl Used {
    /// Takes `bytes` of memory from what the tree may have. An element's lists are cut to what is in
    /// them once it is complete, so the finished tree takes what is counted; a list still growing
    /// may take up to twice its part, which only the elements open at the moment have
    /// ([`MAX_XML_DEPTH`] at most).
    fn take(&mut self, bytes: usize) -> Result<(), XmlProblem> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_XML_TREE_BYTES {
            return Err(XmlProblem::TooLarge);
        }
        Ok(())
    }

    /// Takes what a name takes beside the document.
    fn take_name(&mut self, name: &Cow<'_, str>) -> Result<(), XmlProblem> {
        match name {
            Cow::Borrowed(_) => Ok(()),
            Cow::Owned(name) => self.take(name.capacity() + ALLOCATION),
        }
    }
}

/// How many bytes a value takes beside the document.
fn copied(value: &Piece<'_>) -> usize {
    match value {
        Piece::Borrowed(_) => 0,
        Piece::Owned(text) => text.capacity() + ALLOCATION,
    }
}

/// The line, from 1, of a byte offset.
fn line_of(text: &str, offset: u64) -> usize {
    let end = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(text.len());
    text.as_bytes()
        .get(..end)
        .map_or(0, |b| b.iter().filter(|&&c| c == b'\n').count())
        + 1
}

/// Reads a whole document into its root element.
pub(crate) fn parse(text: &str) -> Result<Element<'_>, ImportError> {
    read(text, MAX_VALUE_BYTES)
}

/// [`parse`] for a document whose root element may hold one long text: the encrypted list of an
/// mRemoteNG file, up to the size of a whole file.
pub(crate) fn parse_with_long_root(text: &str) -> Result<Element<'_>, ImportError> {
    read(text, MAX_FILE_BYTES)
}

fn read(text: &str, root_text: usize) -> Result<Element<'_>, ImportError> {
    let mut reader = Reader::from_str(text);
    let config = reader.config_mut();
    config.check_end_names = true;
    config.expand_empty_elements = false;
    config.trim_text(false);
    let mut stack: Vec<Element<'_>> = Vec::new();
    let mut root: Option<Element<'_>> = None;
    let mut used = Used::default();
    loop {
        let position = reader.buffer_position();
        let fail = |problem| ImportError::Xml {
            line: line_of(text, position),
            problem,
        };
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(e) => {
                let problem = match e {
                    quick_xml::Error::Escape(_) => XmlProblem::UnknownEntity,
                    _ => XmlProblem::NotWellFormed,
                };
                return Err(ImportError::Xml {
                    line: line_of(text, reader.error_position()),
                    problem,
                });
            }
        };
        match event {
            Event::DocType(_) => return Err(fail(XmlProblem::DocumentType)),
            Event::Start(start) => {
                let element =
                    open(text, &start, &stack, root.is_some(), &mut used).map_err(fail)?;
                stack.push(element);
            }
            Event::Empty(start) => {
                let element =
                    open(text, &start, &stack, root.is_some(), &mut used).map_err(fail)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => root = Some(element),
                }
            }
            Event::End(_) => {
                let mut done = stack.pop().ok_or_else(|| fail(XmlProblem::NotWellFormed))?;
                done.children.shrink_to_fit();
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root = Some(done),
                }
            }
            Event::Text(t) => {
                let more = Piece::from_cow(text, t.xml10_content());
                push_text(&mut stack, more, root_text, &mut used).map_err(fail)?;
            }
            Event::CData(c) => {
                let more = Piece::from_cow(text, c.xml10_content());
                push_text(&mut stack, more, root_text, &mut used).map_err(fail)?;
            }
            Event::GeneralRef(r) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) => c,
                    Ok(None) => predefined(&r).ok_or_else(|| fail(XmlProblem::UnknownEntity))?,
                    Err(_) => return Err(fail(XmlProblem::BadCharacterReference)),
                };
                let mut buffer = [0u8; 4];
                let more = Piece::copy(resolved.encode_utf8(&mut buffer));
                push_text(&mut stack, more, root_text, &mut used).map_err(fail)?;
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(ImportError::Xml {
            line: line_of(text, reader.buffer_position()),
            problem: XmlProblem::NotWellFormed,
        });
    }
    root.ok_or(ImportError::Xml {
        line: 1,
        problem: XmlProblem::NoRoot,
    })
}

/// A name of the document, borrowed from it.
fn name_in<'t>(text: &'t str, name: &str) -> Cow<'t, str> {
    within(text, name).map_or_else(|| Cow::Owned(name.to_owned()), Cow::Borrowed)
}

/// A new element, within the bounds: depth, count, attributes, one root.
fn open<'t>(
    text: &'t str,
    start: &BytesStart<'_>,
    stack: &[Element<'t>],
    has_root: bool,
    used: &mut Used,
) -> Result<Element<'t>, XmlProblem> {
    used.elements += 1;
    if used.elements > MAX_XML_ELEMENTS {
        return Err(XmlProblem::TooLarge);
    }
    if stack.len() >= MAX_XML_DEPTH {
        return Err(XmlProblem::TooDeep);
    }
    if stack.is_empty() && has_root {
        return Err(XmlProblem::NotWellFormed);
    }
    // Its place in the list it is in, and the lists it may have itself.
    used.take(size_of::<Element<'_>>() + 2 * ALLOCATION)?;
    let mut element = Element {
        name: name_in(text, start.local_name().as_ref()),
        ..Element::default()
    };
    used.take_name(&element.name)?;
    // An attribute twice is found with a set: the parser's own check compares each name with all
    // the ones before it.
    let mut names: HashSet<Cow<'t, str>> = HashSet::new();
    for attribute in start.attributes().with_checks(false) {
        let attribute = attribute.map_err(|_| XmlProblem::NotWellFormed)?;
        used.attributes += 1;
        if element.attributes.len() >= MAX_XML_ATTRIBUTES
            || used.attributes > MAX_XML_TOTAL_ATTRIBUTES
        {
            return Err(XmlProblem::TooLarge);
        }
        let key: &str = attribute.key.as_ref();
        if key.len() > MAX_VALUE_BYTES {
            return Err(XmlProblem::TooLarge);
        }
        let key = name_in(text, key);
        if !names.insert(key.clone()) {
            return Err(XmlProblem::NotWellFormed);
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| match e {
                quick_xml::Error::Escape(_) => XmlProblem::UnknownEntity,
                _ => XmlProblem::NotWellFormed,
            })?;
        let value = Piece::from_cow(text, value);
        if value.len() > MAX_VALUE_BYTES {
            return Err(XmlProblem::TooLarge);
        }
        used.take(size_of::<(Cow<'_, str>, Piece<'_>)>() + copied(&value))?;
        used.take_name(&key)?;
        element.attributes.push((key, value));
    }
    element.attributes.shrink_to_fit();
    Ok(element)
}

/// Adds character data to the open element, at most `root_text` bytes of it in the root;
/// outside the root only white space may stand.
fn push_text<'t>(
    stack: &mut [Element<'t>],
    more: Piece<'t>,
    root_text: usize,
    used: &mut Used,
) -> Result<(), XmlProblem> {
    let limit = if stack.len() == 1 {
        root_text
    } else {
        MAX_VALUE_BYTES
    };
    match stack.last_mut() {
        Some(element) => {
            if element.text.len().saturating_add(more.len()) > limit {
                return Err(XmlProblem::TooLarge);
            }
            let before = copied(&element.text);
            element.text.append(more);
            used.take(copied(&element.text).saturating_sub(before))
        }
        None if more.trim().is_empty() => Ok(()),
        None => Err(XmlProblem::NotWellFormed),
    }
}

/// XML's five predefined entities.
fn predefined(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn problem(text: &str) -> XmlProblem {
        match parse(text) {
            Err(ImportError::Xml { problem, .. }) => problem,
            other => panic!("expected an XML error, got {other:?}"),
        }
    }

    #[test]
    fn a_document_becomes_a_tree() {
        let root = parse(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- c -->\n\
             <a:Root xmlns:a=\"urn:x\" Name=\"x &amp; y &#x41;\">\
             <Child>one &lt;two&gt; &#65;<![CDATA[<raw>]]></Child><Empty k='v'/></a:Root>",
        )
        .unwrap();
        assert_eq!(root.name, "Root");
        assert_eq!(root.attribute("Name"), Some("x & y A"));
        assert_eq!(root.attribute("xmlns:a"), Some("urn:x"));
        assert_eq!(root.children[0].name, "Child");
        assert_eq!(root.children[0].text(), "one <two> A<raw>");
        assert_eq!(root.children[1].attribute("k"), Some("v"));
    }

    #[test]
    fn document_types_and_entities_are_refused() {
        let laughs = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\">\
                      <!ENTITY lol2 \"&lol;&lol;&lol;\">]><lolz>&lol2;</lolz>";
        assert_eq!(problem(laughs), XmlProblem::DocumentType);
        let xxe = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>";
        assert_eq!(problem(xxe), XmlProblem::DocumentType);
        assert_eq!(problem("<x>&e;</x>"), XmlProblem::UnknownEntity);
        assert_eq!(problem("<x a=\"&e;\"/>"), XmlProblem::UnknownEntity);
        assert_eq!(problem("<x>&#0;</x>"), XmlProblem::BadCharacterReference);
    }

    #[test]
    fn malformed_documents_are_refused() {
        assert_eq!(problem("<a><b></a>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a/><b/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("text<a/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("<a x='1' x='2'/>"), XmlProblem::NotWellFormed);
        assert_eq!(problem("  "), XmlProblem::NoRoot);
    }

    #[test]
    fn bounds_hold() {
        let deep = "<a>".repeat(MAX_XML_DEPTH + 1) + &"</a>".repeat(MAX_XML_DEPTH + 1);
        assert_eq!(problem(&deep), XmlProblem::TooDeep);
        let fine = "<a>".repeat(MAX_XML_DEPTH) + &"</a>".repeat(MAX_XML_DEPTH);
        assert!(parse(&fine).is_ok());
        let long = format!("<a x=\"{}\"/>", "x".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(problem(&long), XmlProblem::TooLarge);
        let text = format!("<a>{}</a>", "&amp;".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(problem(&text), XmlProblem::TooLarge);
        let many: String = (0..=MAX_XML_ATTRIBUTES)
            .map(|i| format!(" a{i}=\"\""))
            .collect();
        assert_eq!(problem(&format!("<a{many}/>")), XmlProblem::TooLarge);
    }

    #[test]
    fn attributes_are_bounded_together() {
        let element = format!(
            "<b{}/>",
            (0..1000).map(|i| format!(" a{i}=''")).collect::<String>()
        );
        let fine = element.repeat(MAX_XML_TOTAL_ATTRIBUTES / 1000);
        assert!(parse(&format!("<a>{fine}</a>")).is_ok());
        assert_eq!(
            problem(&format!("<a>{fine}<b x=''/></a>")),
            XmlProblem::TooLarge
        );
    }

    #[test]
    fn the_bytes_of_the_tree_are_counted_and_its_lists_cut() {
        let root = parse("<a><b x='1' y='2' z='3'><c/></b><b/><b/></a>").unwrap();
        assert_eq!(root.children.capacity(), 3);
        assert_eq!(root.children[0].attributes.capacity(), 3);
        assert_eq!(root.children[0].children.capacity(), 1);
        let mut used = Used::default();
        used.take(MAX_XML_TREE_BYTES).unwrap();
        assert_eq!(used.take(1), Err(XmlProblem::TooLarge));
        assert_eq!(used.take(usize::MAX), Err(XmlProblem::TooLarge));
        // What stands in the document as it is takes nothing beside it; a copy takes its size.
        assert_eq!(copied(&Piece::Borrowed("plain")), 0);
        assert!(copied(&Piece::copy("plain")) >= 5);
    }

    #[test]
    fn only_the_root_may_hold_a_long_text_and_only_when_asked() {
        let long = "x".repeat(MAX_VALUE_BYTES + 1);
        let root = format!("<a>{long}</a>");
        assert_eq!(problem(&root), XmlProblem::TooLarge);
        assert_eq!(parse_with_long_root(&root).unwrap().text(), long);
        assert!(parse_with_long_root(&format!("<a><b>{long}</b></a>")).is_err());
    }

    #[test]
    fn values_are_borrowed_from_the_document() {
        let text = "<a k=\"plain\" e=\"x&amp;y\">password<b/></a>";
        let root = parse(text).unwrap();
        assert!(matches!(root.name, Cow::Borrowed("a")));
        assert!(matches!(
            root.attributes[0],
            (Cow::Borrowed("k"), Piece::Borrowed("plain"))
        ));
        assert!(matches!(root.attributes[1].1, Piece::Owned(_)));
        assert!(matches!(root.text, Piece::Borrowed("password")));
        // And nothing of them is printed.
        assert!(!format!("{root:?}").contains("password"));
    }

    #[test]
    fn control_and_direction_characters_stay_data() {
        let root = parse("<a v=\"x&#x1b;[2J\u{202e}y\">&#x7;</a>").unwrap();
        assert_eq!(root.attribute("v"), Some("x\u{1b}[2J\u{202e}y"));
        assert_eq!(root.text(), "\u{7}");
    }

    #[test]
    fn errors_name_the_line() {
        assert_eq!(
            parse("<a>\n<b>\n</a>").unwrap_err(),
            ImportError::Xml {
                line: 3,
                problem: XmlProblem::NotWellFormed
            }
        );
    }

    proptest! {
        #[test]
        fn any_text_is_read_or_refused(text in "[<>/a-c=\"' &;#x0-9!\\[\\]-]{0,80}") {
            let _ = parse(&text);
        }
    }
}
