//! The values of a file chooser and of a link to open, as they travel between the main process and
//! the program that shows the dialog: the portal helper on Linux, the dialogs helper on Windows.
//!
//! Every variable-length field is bounded while it is decoded. The receiving side turns each into
//! its checked type ([`crate::values`]) through the same constructors that the sending side used.

use asya_connect_ipc::{BoundedString, BoundedVec};
use serde::{Deserialize, Serialize};

use crate::values::{
    ActivationToken, ChooserKind, FileChooserRequest, FileFilter, FilterPattern,
    MAX_ACTIVATION_TOKEN_LEN, MAX_FILE_NAME_LEN, MAX_FILTERS, MAX_LABEL_LEN, MAX_PARENT_WINDOW_LEN,
    MAX_PATH_LEN, MAX_PATTERN_LEN, MAX_PATTERNS, MAX_TITLE_LEN, MAX_WEB_LINK_LEN, OpenLinkRequest,
    ParentWindow, PortalPath, ValueError, WebLink,
};

/// A value that is known to fit its bound: what the checked types hold always does, since they
/// were checked against the same limits. Cut at a character boundary, never failing, if it ever
/// did not; the receiving side then refuses the cut value as it would any other.
pub(crate) fn bounded<const MAX: usize>(text: &str) -> BoundedString<MAX> {
    BoundedString::truncating(text)
}

/// A list known to fit its bound, as [`bounded`] for text.
pub(crate) fn bounded_vec<T, const MAX: usize>(mut items: Vec<T>) -> BoundedVec<T, MAX> {
    items.truncate(MAX);
    BoundedVec::new(items).unwrap_or_default()
}

/// A file chooser, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireChooser {
    kind: ChooserKind,
    title: BoundedString<MAX_TITLE_LEN>,
    accept_label: Option<BoundedString<MAX_LABEL_LEN>>,
    filters: BoundedVec<WireFilter, MAX_FILTERS>,
    current_folder: Option<BoundedString<MAX_PATH_LEN>>,
    suggested_name: Option<BoundedString<MAX_FILE_NAME_LEN>>,
    parent: Option<BoundedString<MAX_PARENT_WINDOW_LEN>>,
}

/// A file filter, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFilter {
    label: BoundedString<MAX_LABEL_LEN>,
    patterns: BoundedVec<WirePattern, MAX_PATTERNS>,
}

/// A filter pattern, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirePattern {
    /// A glob.
    Glob(BoundedString<MAX_PATTERN_LEN>),
    /// A media type.
    MediaType(BoundedString<MAX_PATTERN_LEN>),
}

impl From<&FileChooserRequest> for WireChooser {
    fn from(request: &FileChooserRequest) -> Self {
        let filters = request
            .filters()
            .iter()
            .map(|filter| WireFilter {
                label: bounded(filter.label()),
                patterns: bounded_vec(
                    filter
                        .patterns()
                        .iter()
                        .map(|pattern| match pattern {
                            FilterPattern::Glob(glob) => WirePattern::Glob(bounded(glob)),
                            FilterPattern::MediaType(media_type) => {
                                WirePattern::MediaType(bounded(media_type))
                            }
                        })
                        .collect(),
                ),
            })
            .collect();
        Self {
            kind: request.kind(),
            title: bounded(request.title()),
            accept_label: request.accept_label().map(bounded),
            filters: bounded_vec(filters),
            current_folder: request.current_folder().map(|p| bounded(p.as_str())),
            suggested_name: request.suggested_name().map(bounded),
            parent: request
                .parent()
                .and_then(ParentWindow::portal_id)
                .map(bounded),
        }
    }
}

impl WireChooser {
    pub(crate) fn check(self) -> Result<FileChooserRequest, ValueError> {
        let mut request = FileChooserRequest::new(self.kind, self.title.into_inner())?;
        if let Some(label) = self.accept_label {
            request = request.with_accept_label(label.into_inner())?;
        }
        for filter in self.filters.into_inner() {
            let patterns = filter
                .patterns
                .into_inner()
                .into_iter()
                .map(|pattern| match pattern {
                    WirePattern::Glob(glob) => FilterPattern::glob(glob.into_inner()),
                    WirePattern::MediaType(media_type) => {
                        FilterPattern::media_type(media_type.into_inner())
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            request = request.with_filter(FileFilter::new(filter.label.into_inner(), patterns)?)?;
        }
        if let Some(folder) = self.current_folder {
            request = request.with_current_folder(PortalPath::new(folder.into_inner())?);
        }
        if let Some(name) = self.suggested_name {
            request = request.with_suggested_name(name.into_inner())?;
        }
        if let Some(parent) = self.parent {
            request = request.with_parent(ParentWindow::parse(&parent)?);
        }
        Ok(request)
    }
}

/// A link to open, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOpenLink {
    link: BoundedString<MAX_WEB_LINK_LEN>,
    parent: Option<BoundedString<MAX_PARENT_WINDOW_LEN>>,
    activation_token: Option<BoundedString<MAX_ACTIVATION_TOKEN_LEN>>,
}

impl From<&OpenLinkRequest> for WireOpenLink {
    fn from(request: &OpenLinkRequest) -> Self {
        Self {
            link: bounded(request.link().as_str()),
            parent: request
                .parent()
                .and_then(ParentWindow::portal_id)
                .map(bounded),
            activation_token: request.activation_token().map(|t| bounded(t.as_str())),
        }
    }
}

impl WireOpenLink {
    pub(crate) fn check(self) -> Result<OpenLinkRequest, ValueError> {
        let mut request = OpenLinkRequest::new(WebLink::new(self.link.into_inner())?);
        if let Some(parent) = self.parent {
            request = request.with_parent(ParentWindow::parse(&parent)?);
        }
        if let Some(token) = self.activation_token {
            request = request.with_activation_token(ActivationToken::new(token.into_inner())?);
        }
        Ok(request)
    }
}
