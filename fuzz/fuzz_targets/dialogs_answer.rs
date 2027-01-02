//! Decodes arbitrary bytes as an answer of `asya-connect-dialogs` and checks it as the main process does
//! (crates/platform, `dialogs`): that program has other makers' code in it. Never a panic; accepted
//! paths are absolute, plain, normal and of the number that the kind of dialog allows.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Err(broken) = asya_connect_platform::dialogs::fuzz_answer(bytes) {
        panic!("{broken}");
    }
});
