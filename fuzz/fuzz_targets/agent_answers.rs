//! An ssh-agent is another program: any bytes as its answer, without the length in front, read as a list of
//! keys and as a signature. Never a panic, and never more keys than are taken.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|answer: &[u8]| {
    asya_connect_credentials::fuzzing::agent_answers(answer);
});
