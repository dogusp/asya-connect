//! S5: what an agent answers when a session is bound to it (`session-bind@openssh.com`, PROTOCOL.agent of
//! OpenSSH), and whether it still lists its keys after it. Only the number of keys is said, and nothing of what
//! they are; no signature is asked for, so no agent shows a question.
//!
//! The argument is an agent's socket or pipe; without one the user's own is asked, as the product finds it.

use std::error::Error;
use std::time::Duration;

use asya_connect_platform::agent::{self, AgentAddress, AgentStream};
use signature::Signer;
use ssh_key::Signature;
use ssh_key::private::{Ed25519Keypair, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

type Failed = Box<dyn Error>;

/// Some agents ask the user before they say anything.
const LIMIT: Duration = Duration::from_secs(60);
/// OpenSSH's own.
const LONGEST: usize = 256 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const LIST: u8 = 11;
const KEYS: u8 = 12;
const EXTENSION: u8 = 27;
const EXTENSION_FAILURE: u8 = 28;

fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

async fn ask(agent: &mut AgentStream, request: &[u8]) -> Result<Vec<u8>, Failed> {
    let asking = async {
        agent.write_all(&string(request)).await?;
        agent.flush().await?;
        let length = agent.read_u32().await? as usize;
        if length == 0 || length > LONGEST {
            return Err(format!("an answer of {length} bytes").into());
        }
        let mut answer = vec![0; length];
        agent.read_exact(&mut answer).await?;
        Ok(answer)
    };
    timeout(LIMIT, asking).await?
}

fn meaning(answer: Result<Vec<u8>, Failed>) -> String {
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => return format!("no answer: {error}"),
    };
    match answer[0] {
        SUCCESS => "success".into(),
        FAILURE => "failure".into(),
        EXTENSION_FAILURE => "failure of the extension".into(),
        KEYS => match answer
            .get(1..5)
            .map(|number| number.try_into().map(u32::from_be_bytes))
        {
            Some(Ok(number)) => format!("{number} keys"),
            _ => "a list that is cut short".into(),
        },
        other => format!("message {other}"),
    }
}

/// A binding as a session has one: the host key, the session's identifier, and the key's signature over it.
fn bind(holds: bool) -> Result<Vec<u8>, Failed> {
    // Made up: the host key of no computer.
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let session = [1; 32];
    let signed = if holds { session } else { [2; 32] };
    let signature: Signature = host_key.try_sign(&signed)?;
    Ok([
        &[EXTENSION][..],
        &string(b"session-bind@openssh.com"),
        &string(&host_key.public_key().to_bytes()?),
        &string(&session),
        &string(&Vec::<u8>::try_from(signature)?),
        // Not for forwarding.
        &[0],
    ]
    .concat())
}

async fn one(address: &AgentAddress, holds: bool) -> Result<(), Failed> {
    let mut agent = agent::connect(address, std::env::var_os("SSH_AUTH_SOCK")).await?;
    println!("  the list: {}", meaning(ask(&mut agent, &[LIST]).await));
    println!(
        "  the binding: {}",
        meaning(ask(&mut agent, &bind(holds)?).await)
    );
    println!(
        "  the list again: {}",
        meaning(ask(&mut agent, &[LIST]).await)
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failed> {
    let address = std::env::args_os()
        .nth(1)
        .map_or(AgentAddress::OfTheUser, |path| {
            AgentAddress::At(path.into())
        });
    println!("a binding that holds:");
    one(&address, true).await?;
    println!("a binding of another session:");
    one(&address, false).await
}
