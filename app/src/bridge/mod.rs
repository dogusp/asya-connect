//! The QObjects QML sees (the `cxx-qt-bridge` skill), one module each.

pub(crate) mod native;
pub(crate) mod qtglue;
pub mod shell;
pub mod tree;
pub(crate) mod typed;
pub mod vault;

/// For the tests of the interface: `used` is called as the keeper is when the user does something in one of
/// our windows.
#[doc(hidden)]
pub fn on_use(used: std::sync::Arc<dyn Fn() + Send + Sync>) {
    native::on_use(used);
}

/// For them too: how often what was typed into a field could not be wiped.
#[doc(hidden)]
#[must_use]
pub fn typed_left_behind() -> usize {
    typed::left_behind()
}
