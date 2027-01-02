//! A library that nobody signed. The worker tries to load it ("only Microsoft-signed DLLs").

#[unsafe(no_mangle)]
pub extern "system" fn asya_unsigned() -> u32 {
    7
}
