# Entries of an ad-hoc signed program in a file-based keychain of macOS

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M5 with the
calls of `crates/platform/src/secrets/macos.rs` (`entries.rs`). It is built into two small bundles with one
identifier and two signatures: the second stands for the next version of Asya Connect.

- `./run.sh`: about a minute, no window, in a keychain file of its own in a temporary folder.
- `./run.sh --ask`: seven questions of macOS about that file, one after the other, each announced with what to press.
  Its password is made up and printed.
- `./run.sh --login`: no window; one made-up entry in the user's default keychain, removed also after a failure.

## Without a window

| Part | Question | Answer | What it means for the product |
| --- | --- | --- | --- |
| | Does a new keychain file join the user's search list? | | Yes: the product's own tests change a setting of whoever runs them |
| 1 | Is a new entry readable for us silently, and for nobody else? What does `security dump-keychain -a` print? | | "open to every program": the secret is no secret, and the entry needs an access list made by us. Other lines than expected: the test's reading of them is wrong |
| 1 | Its partition list | | Written down. `cdhash:` of this build is why macOS asks after an update |
| 2 | Does an empty account mean "any" for `SecKeychainFindGenericPassword` and `SecItemDelete`? | | If either does, `remove` may never get one: it does not, and the head of `secrets/macos.rs` can say so as a fact |
| 2 | Can `security` make such an entry, and how does it print it? | | `<NULL>` or several lines: the product's test `a_secret_never_goes_into_an_entry_that_others_may_read` expects something else than it gets |
| 2 | Does removing number 1 leave the one without a name alone? | | If not, a secret of ours or another program's entry goes with it |
| 2 | Adding an account that is there: `errSecDuplicateItem`, and nothing changed? | | If not, a secret could go into an entry that another program made and may read. `add` would have to look first, and could not be sure |
| 2 | Can questions be switched off in the middle of a row of reads, and on again? | | If not, `ask_no_more` does not hold, and the user is asked for every entry after having said no |
| 3 | The next version reads our entry with questions off: which code, how fast? | | **`errSecInteractionNotAllowed` (-25308) is `Locked`, as the design has it. `errSecAuthFailed` (-25293) becomes `Dismissed`: then `sort` has to know whether questions were off.** Waiting for somebody: reading in the background has to go |
| 3 | Can it list, add above it and remove it silently? | | If removing asks, the old secret stays after an update (`OldRemains`) |
| 4 | Can we read an entry that is open to every program? Is it gone after we stored ours? | | Written down; the second: as above |
| 5 | Does `SecItemDelete` with a service alone remove one or all? | | Written down: the product names each |
| 6 | A locked keychain with questions off: listing, reading, adding, unlocking | | As in 3: another code than -25308 or -25315 is not `Locked` in the product, and it would not say "unlock your keychain" |

## With a window (`--ask`)

| Question | Answer | What it means for the product |
| --- | --- | --- |
| Deny: which code? And the next entry after switching questions off? | | Not `Dismissed`: `read_all` goes on asking |
| Allow: how many windows for one read? Asked again the next time? | | Two windows: the text in the app and the guide say so. Asked again: they advise Always Allow |
| Always Allow: silent afterwards, and for the older version too? | | If not, the user is asked after every start, not after every update |
| Locked, Cancel: reading, adding, unlocking | | Another code than `Dismissed`: it would be shown as a failure |
| `unlock(None)` with the right password | | |

## In the user's default keychain (`--login`)

| Question | Answer | What it means for the product |
| --- | --- | --- |
| Adding, reading, the next version reading and removing: the same as in the file? | | The file stands for the default keychain, or it does not |

## What Apple's source makes us expect

Read, not measured (Security-61901.0.87.0.1):

- With questions off, a refused read and a locked keychain both come back as `errSecAuthFailed` (-25293): `securityd`
  refuses with `OPERATION_AUTH_DENIED`, which `SecBase.cpp` turns into that, not into -25308.
- `SecKeychainFindGenericPassword` leaves an account out of its search when its length is 0, so it finds any.
  For `SecItemDelete` the source does not say it as plainly.
- `security` prints nothing behind the `=` of an empty account that has a place in memory, and `<NULL>` of one that
  has none.
- An entry that is open to every program still has a partition list, here `apple-tool:`, so we may be refused it.
- Removing checks no access list, and `SecItemDelete` without a limit takes one entry.

**Not covered:** a question in the user's own login keychain (it would need their password), a keychain that locks
itself after a while, and other versions of macOS than the one of that Mac.
