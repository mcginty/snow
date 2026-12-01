//! Checks that snow wipes secrets before the heap memory holding them is freed.
//!
//! A scanning global allocator searches every block, as it is freed, for known secrets: the
//! static and ephemeral private keys, the PSK, the handshake hash (not secret, but it lives in
//! the same struct as the chaining key, so finding it means that struct wasn't wiped), and
//! (with `risky-raw-split`) the transport keys.
//! With the `zeroize` feature on, no freed block may contain any of them. With it off, the
//! same test must find them, which shows the scanner can detect leftovers.
//!
//! This only covers the heap. Snow keeps its DH, cipher and hash objects in `Box`es, and the
//! test boxes the handshake and transport states so their inline fields (PSKs, chaining key)
//! end up on the heap too. Stack temporaries can't be checked reliably.
//!
//! Note: moving a value out of a `Box` (e.g. `(*boxed).into_transport_mode()`) frees the box
//! without running `Drop`, leaving a copy behind that no library can wipe. The test therefore
//! drops each state while it is still boxed.
//!
//! Keep this file to a single `#[test]`: the allocator's state is process-global, and
//! `cargo test` runs the tests in one binary on parallel threads.
#![cfg(all(
    feature = "use-curve25519",
    feature = "use-chacha20poly1305",
    any(feature = "use-blake2", feature = "use-sha2")
))]
#![allow(unsafe_code)]

use core::{
    alloc::{GlobalAlloc, Layout},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::{alloc::System, sync::OnceLock};

use snow::{
    Builder, Error, HandshakeState,
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
};

const SECRET_NAMES: [&str; 8] = [
    "initiator static key",
    "responder static key",
    "initiator ephemeral key",
    "responder ephemeral key",
    "PSK",
    "handshake hash",
    "transport key 1",
    "transport key 2",
];

/// Secrets known before the handshake starts (indices 0..=4 of `SECRET_NAMES`).
static INPUT_SECRETS: OnceLock<Vec<[u8; 32]>> = OnceLock::new();
/// Secrets only known once the handshake is done (indices 5..=7).
static DERIVED_SECRETS: OnceLock<Vec<[u8; 32]>> = OnceLock::new();

static ARMED: AtomicBool = AtomicBool::new(false);
static BLOCKS_SCANNED: AtomicUsize = AtomicUsize::new(0);
/// Bit `i` is set once secret `i` has been found in a freed block.
static FOUND: AtomicU64 = AtomicU64::new(0);

struct ScanningAllocator;

// SAFETY: every call is forwarded to `System`. `dealloc` only reads the block it is about to
// free; `alloc` hands out zeroed memory so those reads never see uninitialized bytes from the
// OS. Nothing here allocates, so the allocator can't recurse into itself.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: `ptr` is a live allocation of `layout.size()` bytes owned by the caller.
            let block = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            scan(block);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ScanningAllocator = ScanningAllocator;

fn scan(block: &[u8]) {
    BLOCKS_SCANNED.fetch_add(1, Ordering::SeqCst);
    let input = INPUT_SECRETS.get().map_or(&[][..], Vec::as_slice);
    let derived = DERIVED_SECRETS.get().map_or(&[][..], Vec::as_slice);
    for (i, secret) in input.iter().chain(derived).enumerate() {
        if block.windows(secret.len()).any(|window| window == secret) {
            FOUND.fetch_or(1 << i, Ordering::SeqCst);
        }
    }
}

/// A distinctive 32-byte value that won't turn up in memory by chance.
fn secret(seed: u8) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut x = seed.wrapping_mul(71) ^ 0xA5;
    for byte in &mut out {
        x = x.wrapping_mul(29).wrapping_add(seed | 1);
        *byte = x;
    }
    out
}

fn params() -> snow::params::NoiseParams {
    let hash = if cfg!(feature = "use-blake2") { "BLAKE2s" } else { "SHA256" };
    format!("Noise_XXpsk3_25519_ChaChaPoly_{hash}").parse().unwrap()
}

/// Uses `DefaultResolver` explicitly, so `ring`-accelerated builds (whose keys aren't wiped)
/// don't change what is tested, and supplies its own RNG so the test also runs without
/// `use-getrandom`, which is where the zeroize-off control run happens in CI.
struct TestResolver;

/// Never actually used: both sides' ephemeral keys are fixed.
struct FixedRng;

impl Random for FixedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(0x42);
        Ok(())
    }
}

impl CryptoResolver for TestResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(FixedRng))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

/// Run a full XXpsk3 handshake with fixed keys.
fn handshake(keys: &[[u8; 32]]) -> (HandshakeState, HandshakeState) {
    let [i_static, r_static, i_eph, r_eph, psk] = keys else { unreachable!() };
    let build = |static_key, eph_key| {
        Builder::with_resolver(params(), Box::new(TestResolver))
            .local_private_key(static_key)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(eph_key)
            .psk(3, psk)
            .unwrap()
    };
    let mut initiator = build(i_static, i_eph).build_initiator().unwrap();
    let mut responder = build(r_static, r_eph).build_responder().unwrap();

    let mut message = vec![0_u8; 65535];
    let mut payload = vec![0_u8; 65535];
    while !(initiator.is_handshake_finished() && responder.is_handshake_finished()) {
        let (sender, receiver) = if initiator.is_my_turn() {
            (&mut initiator, &mut responder)
        } else {
            (&mut responder, &mut initiator)
        };
        let len = sender.write_message(&[], &mut message).unwrap();
        receiver.read_message(&message[..len], &mut payload).unwrap();
    }
    (initiator, responder)
}

#[test]
fn secrets_are_wiped_before_heap_memory_is_freed() {
    let keys: Vec<[u8; 32]> = (1..=5).map(secret).collect();
    INPUT_SECRETS.set(keys.clone()).unwrap();
    ARMED.store(true, Ordering::SeqCst);

    // 1. Drop finished handshake states while still boxed. They hold the PSK and the
    //    symmetric state inline, plus boxed DH, hash and (post-split) transport ciphers.
    let (hs_initiator, hs_responder) = handshake(&keys);
    let mut boxed_initiator = Box::new(hs_initiator);
    let boxed_responder = Box::new(hs_responder);
    let mut derived = vec![<[u8; 32]>::try_from(boxed_initiator.get_handshake_hash()).unwrap()];
    #[cfg(feature = "risky-raw-split")]
    {
        let (k1, k2) = boxed_initiator.dangerously_get_raw_split();
        derived.extend([k1, k2]);
    }
    DERIVED_SECRETS.set(derived).unwrap();
    // Overwrite in place; must not leak the old value.
    boxed_initiator.set_psk(3, &keys[4]).unwrap();
    drop(boxed_initiator);
    drop(boxed_responder);

    // 2. Convert to transport mode and drop the boxed transport states. The fields
    //    `TransportState` doesn't keep (static/ephemeral DH, hasher, PSKs) are dropped, and
    //    must be wiped, inside `into_transport_mode()`.
    let (hs_initiator, hs_responder) = handshake(&keys);
    let transport_initiator = Box::new(hs_initiator.into_transport_mode().unwrap());
    let transport_responder = Box::new(hs_responder.into_transport_mode().unwrap());
    drop(transport_initiator);
    drop(transport_responder);

    ARMED.store(false, Ordering::SeqCst);
    let found = FOUND.load(Ordering::SeqCst);
    let leaked: Vec<&str> = SECRET_NAMES
        .iter()
        .enumerate()
        .filter(|(i, _)| found & (1 << i) != 0)
        .map(|(_, name)| *name)
        .collect();

    assert!(BLOCKS_SCANNED.load(Ordering::SeqCst) > 0, "the scanning allocator never ran");
    if cfg!(feature = "zeroize") {
        assert!(leaked.is_empty(), "secrets left in freed heap memory: {leaked:?}");
    } else {
        // Control: without wiping, the scanner must find leftovers, or it isn't working.
        assert!(!leaked.is_empty(), "scanner found nothing even with `zeroize` disabled");
    }
}
