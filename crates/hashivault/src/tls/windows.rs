//! Windows: whom the user trusts is in the certificate stores, which only the main process can ask for.

/// None.
pub(super) const BUNDLES: &[&str] = &[];

#[cfg(test)]
mod tests {
    use crate::error::TlsError;
    use crate::tls::Trust;

    #[test]
    fn nobody_is_trusted_without_the_main_process() {
        assert_eq!(Trust::system().unwrap_err(), TlsError::NoSystemRoots);
    }
}
