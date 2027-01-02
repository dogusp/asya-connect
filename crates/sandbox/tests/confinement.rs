//! Linux's own walls, rule by rule (`confinement/linux.rs`): what its helpers need beyond the
//! interface all systems share. What holds on every system is proven by `prisoner`.

#[cfg(target_os = "linux")]
#[path = "confinement/linux.rs"]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

/// The other systems have none of this.
#[cfg(not(target_os = "linux"))]
fn main() {}
