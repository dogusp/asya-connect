# Published test vectors

A public key and a certificate for it, unchanged from `ssh-key` 0.7.1, `tests/examples` (RustCrypto/SSH, Apache-2.0 or
MIT), written by OpenSSH. The private keys of the tests are not here: `../vectors.rs` reads them from the libraries'
packages (passphrases: `hunter42`, and `123` for PuTTY's files), and keys of our own are made while the tests run.
