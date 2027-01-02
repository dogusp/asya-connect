//! The signature of a host key comes from the server, and the key too: reading and checking any bytes as one
//! must stay bounded and never panic, and nobody can make a signature for a key they don't have.
#![no_main]

use asya_connect_hostkeys::{HostKey, PublicKey, RsaHashes, verify, verify_proof};
use libfuzzer_sys::fuzz_target;

/// Public keys of OpenSSH's own tests (`regress/unittests/sshsig/testdata`).
const KEYS: [&str; 5] = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIlizSIN3DQV78VPNjVvvwjgf+P5HqbPYCYu3BOMdjAE",
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBN7LnfPBVdDfBT7KWUley1qo+rjzy0WYkrHpzbhGALXlj8g4K2bFmy81wblCbnHqWgjblv0FoBwUW641o9xEZtw=",
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDfzqWaNEe0mnKPzsGtL6ywya29z/VI83SBdM+z2NnWFgCr3w9xrf9FhUzgdpK7oI7O1AnZmdkPdN79d4GchTaZ+69ASX4OLCKwZ42CVXJEKLvvzt88UV9zHNl8NrsQHapjxLehpIZkrxCrO4bCYYAiaOVBfPon4cJ394P/nwagJJKKsgQIVYIC3642s4L8SaADOxt9x9ohttXMDjS2WBTeE7YnjaR13PwKKwNO0MpAAEVw5pBnJxJ+fscM/5aBctdcFQj3BUzVOJ/V/70xfTzEiy8K8bOjvIuBttMUtIavlKQD606ti6gDtXx+B7SJ3/emdW0bVSLcju96N4DB/Qdmq0V4ESc7CQgkWZl4y0V45V/7iSLiHWsOoC9Kxw28y0uno5elsABMBMC4RYSQhAGXWueCcR7SIL2JT2K0oxbqongW0hvgAIfUShTXHy+qsV5yDaG+p+TkJkEkhtXbwkW4aNpzc7EFnXsWpvyWOiZSKvUasRPbPro0yBvlOMMPsFU=",
    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJsaDYXQYruc6bilCYDIK4YSOeG+zmrRO2M9t03//7LHAAAABHNzaDo=",
    "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBKDVa5jRcT5V7E6ysmwVi7HJWh7p5D+hebLPakQcpnD2ajJZ6G/4WzuhlYWnclWY63JspDp299Rlhq5AT86/g8AAAAAEc3NoOg==",
];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let message = b"what was not signed";
    if let Some(key) = KEYS.get(usize::from(pick)) {
        let Ok(key) = PublicKey::from_openssh(key) else {
            return;
        };
        assert!(verify(&key, message, rest, RsaHashes::Sha2).is_err());
        assert!(verify(&key, message, rest, RsaHashes::Sha1Too).is_err());
        assert!(verify_proof(&key, &[1; 32], rest).is_err());
        return;
    }

    // A key of the server's own: two bytes of length, the key, and the signature.
    let Some((length, rest)) = rest.split_first_chunk::<2>() else {
        return;
    };
    let Some((key, signature)) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
    else {
        return;
    };
    let Ok(key) = HostKey::from_wire(key) else {
        return;
    };
    let key = key.public_key();
    // SHA-1 only adds: what holds without it holds with it.
    if verify(key, message, signature, RsaHashes::Sha2).is_ok() {
        assert!(verify(key, message, signature, RsaHashes::Sha1Too).is_ok());
    }
    let _ = verify_proof(key, &[1; 32], signature);
});
