//! Reads arbitrary bytes as `DISPLAY`, as the user's file of X cookies and as what an X server answers
//! (crates/platform, `display`). Any program of this computer can have an X server's port, so it is hostile
//! input. Never a panic, and what is accepted keeps to the limits.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() else {
        return;
    };
    if let Err(broken) = runtime.block_on(asya_connect_platform::display::fuzz_display(bytes)) {
        panic!("{broken}");
    }
});
