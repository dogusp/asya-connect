//! What `crates/platform/src/secrets/macos.rs` does with an entry, call by call.

use std::time::{Duration, Instant};

use core_foundation::data::CFData;
use security_framework::base::{Error, Result};
use security_framework::item::{
    ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, Limit, Location,
};
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};

/// The service of every entry here begins with this. The product's begin with `io.github.dogusp.AsyaConnect.VaultToken`.
pub const SERVICE: &str = "io.github.dogusp.AsyaConnect.probe.made-up";
pub const SECRET: &str = "a made-up secret";

pub const ITEM_NOT_FOUND: i32 = -25300;
pub const DUPLICATE_ITEM: i32 = -25299;

/// The account of an entry: its number, as the product writes it.
pub fn account(number: u64) -> String {
    format!("{number:020}")
}

/// A keychain file, or the user's default one for `default`.
pub fn open(file: &str) -> Result<SecKeychain> {
    if file == "default" {
        SecKeychain::default()
    } else {
        SecKeychain::open(file)
    }
}

/// `m5_without_questions`.
pub fn quiet() -> Result<KeychainUserInteractionLock> {
    SecKeychain::disable_user_interaction()
}

/// What a call gave and how long it took.
pub struct Outcome {
    pub code: i32,
    pub took: Duration,
    /// What it found, in a word.
    pub what: String,
}

pub fn measured(call: impl FnOnce() -> Result<String>) -> Outcome {
    let begun = Instant::now();
    let result = call();
    let took = begun.elapsed();
    match result {
        Ok(what) => Outcome {
            code: 0,
            took,
            what,
        },
        Err(error) => Outcome {
            code: error.code(),
            took,
            what: "-".to_owned(),
        },
    }
}

/// `sort` of the product: which of its errors a code becomes.
pub fn sorted(code: i32) -> &'static str {
    match code {
        0 => "done",
        -128 | -25293 => "Dismissed",
        -25308 | -25315 => "Locked",
        -25307 | -25294 => "NoDefaultKeyring",
        -25291 => "Unavailable",
        DUPLICATE_ITEM => "taken",
        ITEM_NOT_FOUND => "not there",
        _ => "Failed",
    }
}

fn name(code: i32) -> String {
    match code {
        0 => "errSecSuccess".to_owned(),
        -128 => "errSecUserCanceled".to_owned(),
        -25291 => "errSecNotAvailable".to_owned(),
        -25293 => "errSecAuthFailed".to_owned(),
        -25294 => "errSecNoSuchKeychain".to_owned(),
        DUPLICATE_ITEM => "errSecDuplicateItem".to_owned(),
        ITEM_NOT_FOUND => "errSecItemNotFound".to_owned(),
        -25307 => "errSecNoDefaultKeychain".to_owned(),
        -25308 => "errSecInteractionNotAllowed".to_owned(),
        -25315 => "errSecInteractionRequired".to_owned(),
        code => Error::from_code(code).to_string(),
    }
}

impl Outcome {
    /// `code milliseconds what`, for the other program.
    pub fn line(&self) -> String {
        format!("{} {} {}", self.code, self.took.as_millis(), self.what)
    }

    pub fn from_line(line: &str) -> Option<Self> {
        let mut words = line.splitn(3, ' ');
        Some(Self {
            code: words.next()?.parse().ok()?,
            took: Duration::from_millis(words.next()?.parse().ok()?),
            what: words.next()?.to_owned(),
        })
    }

    pub fn show(&self) -> String {
        format!(
            "{} {}, {}, {} ms; the product: {}",
            self.code,
            name(self.code),
            self.what,
            self.took.as_millis(),
            sorted(self.code)
        )
    }
}

/// An account of `None` is not named at all; an empty one is named.
fn search(keychain: &SecKeychain, service: &str, account: Option<&str>) -> ItemSearchOptions {
    let mut search = ItemSearchOptions::new();
    search
        .keychains(std::slice::from_ref(keychain))
        .class(ItemClass::generic_password())
        .service(service);
    if let Some(account) = account {
        search.account(account);
    }
    search
}

/// The accounts of the entries of a service; only names are read.
pub fn list(keychain: &SecKeychain, service: &str) -> Result<Vec<String>> {
    let mut search = search(keychain, service, None);
    search.load_attributes(true).limit(Limit::All);
    match search.search() {
        Ok(found) => {
            let mut accounts: Vec<String> = found
                .iter()
                .map(|entry| {
                    let account = entry.simplify_dict().and_then(|mut all| all.remove("acct"));
                    account.unwrap_or_else(|| "(no account)".to_owned())
                })
                .collect();
            accounts.sort();
            Ok(accounts)
        }
        Err(error) if error.code() == ITEM_NOT_FOUND => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// Reads an entry and says which secret it was.
pub fn read(keychain: &SecKeychain, service: &str, account: &str) -> Outcome {
    measured(|| {
        let (secret, _item) = keychain.find_generic_password(service, account)?;
        Ok(if &*secret == SECRET.as_bytes() {
            "our secret".to_owned()
        } else {
            "another secret".to_owned()
        })
    })
}

pub fn add(keychain: &SecKeychain, service: &str, account: &str, secret: &str) -> Outcome {
    measured(|| {
        let mut options = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data: CFData::from_buffer(secret.as_bytes()),
        });
        options
            .set_service(service)
            .set_account_name(account)
            .set_label("Asya Connect, made up for a measurement")
            .set_location(Location::FileKeychain(keychain.clone()));
        options.add().map(|()| "added".to_owned())
    })
}

pub fn remove(keychain: &SecKeychain, service: &str, account: Option<&str>) -> Outcome {
    measured(|| {
        search(keychain, service, account)
            .delete()
            .map(|()| "removed".to_owned())
    })
}

/// How often this Mac wanted to ask the user something about a keychain, questions that were switched off
/// too. Not in Apple's headers, so it is looked for while running.
pub fn attempts() -> Option<u32> {
    type Ask = unsafe extern "C" fn(*mut u32) -> i32;
    // SAFETY: the name ends with a zero.
    let found = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            c"SecKeychainGetUserPromptAttempts".as_ptr(),
        )
    };
    if found.is_null() {
        return None;
    }
    let mut number = 0;
    // SAFETY: `SecKeychainPriv.h` declares it so, and `number` is a place for the answer.
    let code = unsafe { std::mem::transmute::<*mut libc::c_void, Ask>(found)(&mut number) };
    (code == 0).then_some(number)
}
