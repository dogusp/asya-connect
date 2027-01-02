//! Decodes arbitrary bytes as the vault-client helper's messages and answers: what a
//! compromised helper controls (`FromVaultClient`, the answer it writes), and what the
//! helper reads from the main process (`ToVaultClient`). Never a panic; a message that decodes
//! encodes back to the same message within one packet; an answer that decodes encodes to bytes
//! that decode to the same encoding, within the answer bound.
//!
//! The first byte chooses the decoder.

#![no_main]

use asya_connect_ipc::vault::{
    FromVaultClient, MAX_ANSWER_BYTES, Operation, ToVaultClient, VaultAnswer,
};
use asya_connect_ipc::{HelperMessage, MAX_HANDLES_PER_PACKET, MAX_PACKET_BYTES};
use libfuzzer_sys::fuzz_target;

fn message<M: HelperMessage + PartialEq + std::fmt::Debug>(bytes: &[u8]) {
    if let Ok(message) = M::decode(bytes) {
        let _ = message.name();
        let encoded = message.encode();
        assert!(matches!(&encoded, Ok(e) if e.len() <= bytes.len() && e.len() <= MAX_PACKET_BYTES));
        let decoded = encoded.ok().map(|e| M::decode(&e).ok());
        assert_eq!(decoded, Some(Some(message)));
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&which, bytes)) = input.split_first() else {
        return;
    };
    match which % 3 {
        0 => message::<FromVaultClient>(bytes),
        1 => {
            message::<ToVaultClient>(bytes);
            if let Ok(ToVaultClient::Request(request)) = ToVaultClient::decode(bytes) {
                assert!((1..=MAX_HANDLES_PER_PACKET).contains(&request.handle_count()));
            }
        }
        _ => {
            if let Ok(answer) = VaultAnswer::decode(bytes) {
                let _ = answer.name();
                let _ = answer.answers(&Operation::LookupSelf);
                let encoded = answer.encode();
                let Ok(encoded) = encoded else {
                    panic!("an answer that decoded does not encode");
                };
                assert!(encoded.len() <= bytes.len() && encoded.len() <= MAX_ANSWER_BYTES);
                let again = VaultAnswer::decode(&encoded).ok().map(|a| a.encode().ok());
                assert_eq!(
                    again.flatten().as_deref().map(|e| e.as_slice()),
                    Some(encoded.as_slice())
                );
            }
        }
    }
});
