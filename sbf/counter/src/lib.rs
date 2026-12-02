//! A dependency-free SBF program, used as the offline build fixture.
//!
//! It deliberately carries no `solana-program` dependency: the point of the
//! fixture is to prove that `cargo-build-sbf` and the pinned platform-tools
//! compile *without network access*, so that path must not need a crates.io
//! fetch. The program reads the serialized instruction header the runtime
//! passes in, validates it and returns `0` (success) or a small error code.
//!
//! Nothing here is a chain program with business logic; it is the compile
//! target the lab hands to `ability.solana_build`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

/// The runtime passes a pointer to `u64 num_accounts` followed by the account
/// headers, then the instruction data. A null pointer or zero accounts is
/// treated as a malformed instruction.
const ERR_NULL: u64 = 1;
const ERR_NO_ACCOUNTS: u64 = 2;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

/// Read the leading `u64` account count from the serialized input.
///
/// # Safety
/// The host guarantees `input` points at a readable, `u64`-aligned buffer whose
/// first eight bytes are the account count.
#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
    if input.is_null() {
        return ERR_NULL;
    }
    let mut header = [0u8; 8];
    core::ptr::copy_nonoverlapping(input, header.as_mut_ptr(), 8);
    if u64::from_le_bytes(header) == 0 {
        return ERR_NO_ACCOUNTS;
    }
    0
}
