//! Input from the window to the server: keys, pasted and typed text, mouse, wheel and focus.
//!
//! The encoders are pure functions of the input and the terminal's modes, so the window can use
//! [`inspect_paste`] itself before a paste leaves the main process; the worker encodes with the
//! modes it holds, which are always current.

mod keys;
mod mouse;

pub use asya_connect_terminal_wire::paste::{
    BRACKET_END, BRACKET_START, PasteConfirmation, PasteEncoder, PasteReview, PasteWarnings,
    encode_typed_text, inspect_paste,
};
pub use keys::{KeyModes, encode_key};
pub use mouse::{WHEEL_SCROLL_LINES, WheelAction, encode_focus, encode_mouse, wheel_action};
