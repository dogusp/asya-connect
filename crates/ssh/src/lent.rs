//! What the terminals lend to the server: the user's agent and the X display. Only while a terminal lends
//! it may the server open a channel to it.

use std::hint::black_box;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// A cookie that we made up for one terminal.
pub(crate) type Cookie = [u8; 16];

#[derive(Default)]
struct State {
    agents: usize,
    cookies: Vec<Cookie>,
}

/// What is lent now. Clones are the same.
#[derive(Clone, Default)]
pub(crate) struct Lent(Arc<Mutex<State>>);

enum What {
    Agent,
    Display(Cookie),
}

/// Something is lent for as long as this is there.
pub(crate) struct Loan {
    lent: Lent,
    what: What,
}

impl Lent {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn lend_agent(&self) -> Loan {
        self.state().agents += 1;
        Loan {
            lent: self.clone(),
            what: What::Agent,
        }
    }

    pub(crate) fn lend_display(&self, cookie: Cookie) -> Loan {
        self.state().cookies.push(cookie);
        Loan {
            lent: self.clone(),
            what: What::Display(cookie),
        }
    }

    pub(crate) fn has_agent(&self) -> bool {
        self.state().agents > 0
    }

    pub(crate) fn has_display(&self) -> bool {
        !self.state().cookies.is_empty()
    }

    /// Whether `shown` is the cookie of a terminal that lends the display. How long it takes does not say how
    /// much of it is right.
    pub(crate) fn is_cookie(&self, shown: &[u8]) -> bool {
        let state = self.state();
        let Ok(shown) = Cookie::try_from(shown) else {
            return false;
        };
        state.cookies.iter().fold(false, |found, cookie| {
            let differs = cookie.iter().zip(&shown).fold(0, |differs, (one, other)| {
                black_box(differs | (one ^ other))
            });
            found | (differs == 0)
        })
    }
}

impl Drop for Loan {
    fn drop(&mut self) {
        let mut state = self.lent.state();
        match self.what {
            What::Agent => state.agents = state.agents.saturating_sub(1),
            What::Display(cookie) => {
                if let Some(at) = state.cookies.iter().position(|known| *known == cookie) {
                    state.cookies.swap_remove(at);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loan_ends_with_its_terminal() {
        let lent = Lent::default();
        assert!(!lent.has_agent() && !lent.has_display());
        let agents = [lent.lend_agent(), lent.lend_agent()];
        let first = lent.lend_display([1; 16]);
        let second = lent.lend_display([2; 16]);
        assert!(lent.has_agent() && lent.is_cookie(&[1; 16]) && lent.is_cookie(&[2; 16]));
        drop(first);
        assert!(!lent.is_cookie(&[1; 16]) && lent.is_cookie(&[2; 16]));
        drop((agents, second));
        assert!(!lent.has_agent() && !lent.has_display());
        assert!(!lent.is_cookie(&[2; 16]));
    }

    #[test]
    fn a_cookie_is_right_only_as_a_whole() {
        let lent = Lent::default();
        let _loan = lent.lend_display([7; 16]);
        for at in 0..16 {
            let mut shown = [7; 16];
            shown[at] ^= 0x80;
            assert!(!lent.is_cookie(&shown), "{at}");
        }
        assert!(!lent.is_cookie(&[7; 15]) && !lent.is_cookie(&[7; 17]) && !lent.is_cookie(&[]));
    }
}
