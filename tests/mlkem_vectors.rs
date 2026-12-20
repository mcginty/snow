#![cfg(all(feature = "vector-tests", feature = "use-mlkem", feature = "default-resolver-crypto"))]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::shadow_reuse, clippy::shadow_unrelated, clippy::missing_assert_message)]
//! Test vectors for the "mlkem" modifier (see `NoiseMLKEM.md`).
//!
//! `tests/vectors/mlkem.json` is a selection of the vectors that the Noise authors published
//! with the draft. It follows the Cacophony format that the other vector files use, with these
//! differences:
//!
//! * `init_static`, `resp_static` and `init_ephemeral` are private keys in seed form: the 64-byte
//!   ML-KEM seed `d || z`, followed by the DH private key for a hybrid.
//! * `init_nonces` and `resp_nonces` list the 16-byte `r` values that party sends, in order.
//!   Each is present only when that party sends a message with a `psk` token.
//! * `init_encaps_randomness` and `resp_encaps_randomness` list the randomness of each
//!   encapsulation that party performs, in order: the 32-byte ML-KEM `m`, followed for a hybrid
//!   by the private key of the fresh DH key pair.
//! * `handshake_hash` is the final `h`.
//! * The last four `messages` are transport messages. The parties alternate, the initiator
//!   first, so each sends two. In the one-way pattern N the initiator sends all four.
//!
//! To check a file in this format that another implementation wrote:
//!
//! ```text
//! SNOW_MLKEM_CHECK_VECTORS=/path/to/vectors.json \
//!     cargo test --features "use-mlkem vector-tests" --test mlkem_vectors -- --nocapture
//! ```

use std::{
    collections::VecDeque,
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use serde_json::Value;
use snow::{
    Builder, Error, HandshakeState,
    params::{CipherChoice, DHChoice, HandshakeModifier, HashChoice, KemChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
};

const VECTORS_PATH: &str = "tests/vectors/mlkem.json";
const NONCE_LEN: usize = 16;

/// The random values one party draws during a handshake, other than its ephemeral key.
#[derive(Default)]
struct Draws {
    nonces: VecDeque<Vec<u8>>,
    /// The encapsulation randomness, end to end. The library draws the ML-KEM `m` and the DH
    /// private key of a hybrid separately, and in the order the vectors list them.
    encapsulations: VecDeque<u8>,
}

/// Hands back recorded values. A nonce is the only draw of 16 bytes.
struct ScriptedRng(Arc<Mutex<Draws>>);

impl Random for ScriptedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let mut draws = self.0.lock().unwrap();
        if dest.len() == NONCE_LEN {
            dest.copy_from_slice(&draws.nonces.pop_front().ok_or(Error::Rng)?);
        } else {
            let len = dest.len();
            if draws.encapsulations.len() < len {
                return Err(Error::Rng);
            }
            for (byte, drawn) in dest.iter_mut().zip(draws.encapsulations.drain(..len)) {
                *byte = drawn;
            }
        }
        Ok(())
    }
}

/// The default resolver with a scripted random number generator.
struct ScriptedResolver(Arc<Mutex<Draws>>);

impl CryptoResolver for ScriptedResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(ScriptedRng(Arc::clone(&self.0))))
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

    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        DefaultResolver.resolve_kem(choice)
    }
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn draws(vector: &Value, nonces: &str, encapsulations: &str) -> Arc<Mutex<Draws>> {
    let list = |key: &str| -> Vec<Vec<u8>> {
        vector
            .get(key)
            .map(|v| v.as_array().unwrap().iter().map(unhex).collect())
            .unwrap_or_default()
    };
    Arc::new(Mutex::new(Draws {
        nonces: list(nonces).into(),
        encapsulations: list(encapsulations).concat().into(),
    }))
}

fn build(
    vector: &Value,
    params: &NoiseParams,
    initiator: bool,
    draws: &Arc<Mutex<Draws>>,
) -> HandshakeState {
    let side = if initiator { "init" } else { "resp" };
    let field = |key: &str| vector.get(format!("{side}_{key}")).map(unhex);
    let prologue = field("prologue").unwrap();
    let psk: Option<[u8; 32]> =
        vector.get(format!("{side}_psks")).map(|psks| unhex(&psks[0]).try_into().unwrap());
    let (local, remote, ephemeral) = (field("static"), field("remote_static"), field("ephemeral"));

    let resolver = ScriptedResolver(Arc::clone(draws));
    let mut builder =
        Builder::with_resolver(params.clone(), Box::new(resolver)).prologue(&prologue).unwrap();
    if let Some(psk) = &psk {
        for modifier in &params.handshake.modifiers.list {
            if let HandshakeModifier::Psk(n) = *modifier {
                builder = builder.psk(n, psk).unwrap();
            }
        }
    }
    if let Some(key) = &local {
        builder = builder.local_private_key(key).unwrap();
    }
    if let Some(key) = &remote {
        builder = builder.remote_public_key(key).unwrap();
    }
    if let Some(key) = &ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(key);
    }
    if initiator { builder.build_initiator().unwrap() } else { builder.build_responder().unwrap() }
}

/// Run the handshake a vector describes and compare every output with it. Returns `false`
/// without running it if this build has no implementation of the vector's DH function.
fn check(vector: &Value) -> bool {
    let name = vector["protocol_name"].as_str().unwrap();
    let Ok(params) = name.parse::<NoiseParams>() else {
        return false;
    };
    if params.dh != DHChoice::NoDh && DefaultResolver.resolve_dh(&params.dh).is_none() {
        return false;
    }
    let oneway = params.handshake.pattern.is_oneway();
    let messages = vector["messages"].as_array().unwrap();

    let init_draws = draws(vector, "init_nonces", "init_encaps_randomness");
    let resp_draws = draws(vector, "resp_nonces", "resp_encaps_randomness");
    let mut init = build(vector, &params, true, &init_draws);
    let mut resp = build(vector, &params, false, &resp_draws);

    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let mut messages = messages.iter().enumerate();
    for (i, message) in messages.by_ref() {
        let payload = unhex(&message["payload"]);
        let (send, recv) = if i % 2 == 0 { (&mut init, &mut resp) } else { (&mut resp, &mut init) };
        let len = send.write_message(&payload, &mut buf).unwrap();
        assert_eq!(
            hex::encode(&buf[..len]),
            message["ciphertext"].as_str().unwrap(),
            "{name}: handshake message {i}"
        );
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_slice(), "{name}: handshake payload {i}");
        if send.is_handshake_finished() {
            break;
        }
    }
    assert!(init.is_handshake_finished() && resp.is_handshake_finished(), "{name}");
    let expected_hash = vector["handshake_hash"].as_str().unwrap();
    assert_eq!(hex::encode(init.get_handshake_hash()), expected_hash, "{name}: handshake hash");
    assert_eq!(hex::encode(resp.get_handshake_hash()), expected_hash, "{name}: handshake hash");

    let mut init = init.into_transport_mode().unwrap();
    let mut resp = resp.into_transport_mode().unwrap();
    let mut transport_messages = 0;
    for (j, (i, message)) in messages.enumerate() {
        let payload = unhex(&message["payload"]);
        let (send, recv) =
            if oneway || j % 2 == 0 { (&mut init, &mut resp) } else { (&mut resp, &mut init) };
        let len = send.write_message(&payload, &mut buf).unwrap();
        assert_eq!(
            hex::encode(&buf[..len]),
            message["ciphertext"].as_str().unwrap(),
            "{name}: message {i}"
        );
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_slice(), "{name}: payload {i}");
        transport_messages += 1;
    }
    assert!(transport_messages > 0, "{name}: no transport messages");

    // Every recorded random value was used.
    for draws in [init_draws, resp_draws] {
        let draws = draws.lock().unwrap();
        assert!(draws.nonces.is_empty() && draws.encapsulations.is_empty(), "{name}");
    }
    true
}

/// Check every vector in a file, returning how many ran and how many were skipped.
fn check_file(path: impl AsRef<Path>) -> (usize, usize) {
    let text = fs::read_to_string(path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert_ne!(vectors.len(), 0, "the file has no vectors");
    let run = vectors.iter().filter(|vector| check(vector)).count();
    (run, vectors.len() - run)
}

#[test]
fn mlkem_vectors() {
    // Every pattern with no PSK and with one at each placement, and one vector at the edges of
    // the X25519 encoding. None use a DH function that the default resolver lacks.
    assert_eq!(check_file(VECTORS_PATH), (13 + 47 + 1, 0));
}

#[test]
fn other_vectors() {
    let Some(path) = std::env::var_os("SNOW_MLKEM_CHECK_VECTORS") else {
        return;
    };
    let (run, skipped) = check_file(&path);
    println!(
        "{}: {run} vectors checked, {skipped} skipped for a DH function this build lacks",
        path.to_string_lossy()
    );
}
