//! Reads arbitrary text as a proxy command, with arbitrary values for its tokens, as a shared source or an
//! imported file may have written both (crates/broker, docs/SSH.md 6.2): never a panic, and no value makes
//! another word or an option of one. The input is the command and then the host, the host as it was
//! typed, the user and the alias, each on a line of its own; without the last line there is no alias.

#![no_main]

use asya_connect_broker::Tokens;
use asya_connect_broker::fuzzing::check_proxy_command;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let mut lines = text.splitn(5, '\n');
    let mut line = || lines.next().unwrap_or_default();
    let (command, host, typed, user) = (line(), line(), line(), line());
    let tokens = Tokens {
        host,
        typed,
        port: 22,
        user,
        alias: lines.next(),
    };
    check_proxy_command(command, &tokens);
});
