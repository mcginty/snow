#![cfg(all(
    feature = "std",
    feature = "use-mlkem",
    feature = "use-aes-gcm",
    feature = "use-chacha20poly1305",
    feature = "use-sha2",
    feature = "use-getrandom"
))]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::shadow_reuse, clippy::shadow_unrelated, clippy::missing_assert_message)]
//! End-to-end tests of the "mlkem" modifier (see `NoiseMLKEM.md`).

use snow::{
    Builder, Error, HandshakeState,
    error::{InitStage, Prerequisite},
    params::{HandshakeModifier, NoiseParams},
};

/// The 13 patterns of the draft, with the number of handshake messages in each.
const PATTERNS: &[(&str, usize)] = &[
    ("N", 1),
    ("NN", 2),
    ("NK", 2),
    ("NX1", 3),
    ("X1N", 4),
    ("X1K", 4),
    ("X1X1", 4),
    ("KN", 2),
    ("KKnoss+", 2),
    ("KX1", 3),
    ("IN", 2),
    ("IKnoss+", 2),
    ("IX1", 3),
];

/// Both ML-KEM parameter sets, alone and with each DH function the default resolver has.
const KEMS: &[&str] = &[
    "MLKEM768",
    "MLKEM1024",
    #[cfg(feature = "use-curve25519")]
    "MLKEM768+25519",
    #[cfg(feature = "use-curve25519")]
    "MLKEM1024+25519",
    // Not in the draft, but any DH function can be half of a hybrid.
    #[cfg(feature = "p256")]
    "MLKEM768+P256",
    #[cfg(feature = "p256")]
    "MLKEM1024+P256",
    #[cfg(feature = "p521")]
    "MLKEM768+P521",
    #[cfg(feature = "p521")]
    "MLKEM1024+P521",
];

/// ML-KEM-768 public key and ciphertext lengths.
const KEY_768: usize = 1184;
const CT_768: usize = 1088;
const TAG: usize = 16;
const NONCE: usize = 16;

/// Every handshake name the tests cover: each pattern alone and with one PSK at each placement.
fn handshake_names() -> Vec<String> {
    let mut names = vec![];
    for (pattern, messages) in PATTERNS {
        names.push(format!("{pattern}mlkem"));
        for psk in 0..=*messages {
            names.push(format!("{pattern}psk{psk}+mlkem"));
        }
    }
    names
}

fn build_pair(params: &NoiseParams, psk: &[u8; 32]) -> (HandshakeState, HandshakeState) {
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let pattern = params.handshake.pattern;

    let mut init = Builder::new(params.clone());
    let mut resp = Builder::new(params.clone());
    for modifier in &params.handshake.modifiers.list {
        if let HandshakeModifier::Psk(n) = *modifier {
            init = init.psk(n, psk).unwrap();
            resp = resp.psk(n, psk).unwrap();
        }
    }
    if pattern.needs_local_static_key(true) {
        init = init.local_private_key(&init_static.private).unwrap();
    }
    if pattern.needs_local_static_key(false) {
        resp = resp.local_private_key(&resp_static.private).unwrap();
    }
    if pattern.need_known_remote_pubkey(true) {
        init = init.remote_public_key(&resp_static.public).unwrap();
    }
    if pattern.need_known_remote_pubkey(false) {
        resp = resp.remote_public_key(&init_static.public).unwrap();
    }
    (init.build_initiator().unwrap(), resp.build_responder().unwrap())
}

/// Run a whole handshake with the payloads "payload 0", "payload 1" and so on, returning the
/// handshake messages.
fn run_handshake(init: &mut HandshakeState, resp: &mut HandshakeState) -> Vec<Vec<u8>> {
    let mut buf = vec![0_u8; 65535];
    let mut out = vec![0_u8; 65535];
    let mut messages = vec![];
    let mut i = 0;
    while !init.is_handshake_finished() {
        let payload = format!("payload {i}");
        let (send, recv) =
            if i % 2 == 0 { (&mut *init, &mut *resp) } else { (&mut *resp, &mut *init) };
        let len = send.write_message(payload.as_bytes(), &mut buf).unwrap();
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_bytes());
        messages.push(buf[..len].to_vec());
        i += 1;
    }
    assert!(resp.is_handshake_finished());
    messages
}

#[test]
fn every_pattern_completes_with_every_kem() {
    let psk = [0x5a_u8; 32];
    let mut count = 0;
    for handshake in handshake_names() {
        for (i, kem) in KEMS.iter().enumerate() {
            let symmetric = if i % 2 == 0 { "ChaChaPoly_SHA256" } else { "AESGCM_SHA512" };
            let name = format!("Noise_{handshake}_{kem}_{symmetric}");
            let params: NoiseParams = name.parse().unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let (mut init, mut resp) = build_pair(&params, &psk);
            run_handshake(&mut init, &mut resp);
            assert_eq!(init.get_handshake_hash(), resp.get_handshake_hash(), "{name}");

            let oneway = params.handshake.pattern.is_oneway();
            let mut init = init.into_transport_mode().unwrap();
            let mut resp = resp.into_transport_mode().unwrap();
            let (mut buf, mut out) = (vec![0_u8; 1024], vec![0_u8; 1024]);
            let len = init.write_message(b"from the initiator", &mut buf).unwrap();
            let out_len = resp.read_message(&buf[..len], &mut out).unwrap();
            assert_eq!(&out[..out_len], b"from the initiator", "{name}");
            if !oneway {
                let len = resp.write_message(b"from the responder", &mut buf).unwrap();
                let out_len = init.read_message(&buf[..len], &mut out).unwrap();
                assert_eq!(&out[..out_len], b"from the responder", "{name}");
            }
            count += 1;
        }
    }
    // 13 patterns, plus 47 single-PSK placements, for every KEM choice.
    assert_eq!(count, (13 + 47) * KEMS.len());
}

#[cfg(feature = "use-curve25519")]
#[test]
fn message_sizes_match_the_token_sizes() {
    // ML-KEM-1024 with X25519: public key and ciphertext are both 1568 + 32 bytes.
    const KEY: usize = 1568 + 32;
    const CT: usize = 1568 + 32;
    const PAYLOAD: usize = 9; // "payload N"

    let sizes = |handshake: &str| -> Vec<usize> {
        let name = format!("Noise_{handshake}_MLKEM1024+25519_AESGCM_SHA512");
        let (mut init, mut resp) = build_pair(&name.parse().unwrap(), &[1_u8; 32]);
        run_handshake(&mut init, &mut resp).iter().map(Vec::len).collect()
    };

    // -> e / <- ekem, s / -> skem
    assert_eq!(
        sizes("NX1mlkem"),
        [KEY + PAYLOAD, CT + (KEY + TAG) + (PAYLOAD + TAG), (CT + TAG) + (PAYLOAD + TAG)]
    );
    // -> e / <- ekem, s / -> skem, s / <- skem
    assert_eq!(
        sizes("X1X1mlkem"),
        [
            KEY + PAYLOAD,
            CT + (KEY + TAG) + (PAYLOAD + TAG),
            (CT + TAG) + (KEY + TAG) + (PAYLOAD + TAG),
            (CT + TAG) + (PAYLOAD + TAG)
        ]
    );
    // <- s ... -> e, skem / <- ekem: the first skem has no key yet, so it is in clear.
    assert_eq!(sizes("NKmlkem"), [KEY + CT + (PAYLOAD + TAG), CT + (PAYLOAD + TAG)]);
    // <- s ... -> skem
    assert_eq!(sizes("Nmlkem"), [CT + (PAYLOAD + TAG)]);
    // -> psk, r, e, skem / <- ekem: the nonce is in clear, and the skem is encrypted.
    assert_eq!(
        sizes("NKpsk0+mlkem"),
        [NONCE + KEY + (CT + TAG) + (PAYLOAD + TAG), CT + (PAYLOAD + TAG)]
    );
    // -> e / <- ekem, psk, r: the responder's nonce, also in clear.
    assert_eq!(sizes("NNpsk2+mlkem"), [KEY + PAYLOAD, CT + NONCE + (PAYLOAD + TAG)]);
    // -> e / <- ekem / -> s, psk, r / <- skem
    assert_eq!(
        sizes("X1Npsk3+mlkem"),
        [
            KEY + PAYLOAD,
            CT + (PAYLOAD + TAG),
            (KEY + TAG) + NONCE + (PAYLOAD + TAG),
            (CT + TAG) + (PAYLOAD + TAG)
        ]
    );
}

#[test]
fn key_lengths() {
    for (kem, public, private) in [
        ("MLKEM768", 1184, 64),
        ("MLKEM1024", 1568, 64),
        #[cfg(feature = "use-curve25519")]
        ("MLKEM768+25519", 1184 + 32, 64 + 32),
        #[cfg(feature = "use-curve25519")]
        ("MLKEM1024+25519", 1568 + 32, 64 + 32),
        #[cfg(feature = "p256")]
        ("MLKEM1024+P256", 1568 + 65, 64 + 32),
        #[cfg(feature = "p521")]
        ("MLKEM1024+P521", 1568 + 66, 64 + 66),
    ] {
        let params: NoiseParams = format!("Noise_NNmlkem_{kem}_ChaChaPoly_SHA256").parse().unwrap();
        let keypair = Builder::new(params).generate_keypair().unwrap();
        assert_eq!((keypair.public.len(), keypair.private.len()), (public, private), "{kem}");
    }
}

#[test]
fn a_private_key_gives_back_its_public_key() {
    // KN: the responder is configured with the initiator's public key, so the handshake only
    // works if the initiator derives the same one from its private key.
    for kem in KEMS {
        let params: NoiseParams = format!("Noise_KNmlkem_{kem}_ChaChaPoly_SHA256").parse().unwrap();
        let keypair = Builder::new(params.clone()).generate_keypair().unwrap();
        let mut init = Builder::new(params.clone())
            .local_private_key(&keypair.private)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut resp = Builder::new(params)
            .remote_public_key(&keypair.public)
            .unwrap()
            .build_responder()
            .unwrap();
        run_handshake(&mut init, &mut resp);
        assert_eq!(resp.get_remote_static().unwrap(), &keypair.public[..], "{kem}");
    }
}

#[cfg(feature = "use-curve25519")]
#[test]
fn remote_static_keys_are_reported() {
    let params: NoiseParams = "Noise_X1X1mlkem_MLKEM768+25519_ChaChaPoly_SHA256".parse().unwrap();
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();

    let mut init = Builder::new(params.clone())
        .local_private_key(&init_static.private)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut resp = Builder::new(params)
        .local_private_key(&resp_static.private)
        .unwrap()
        .build_responder()
        .unwrap();
    assert!(init.get_remote_static().is_none());
    run_handshake(&mut init, &mut resp);
    assert_eq!(init.get_remote_static().unwrap(), &resp_static.public[..]);
    assert_eq!(resp.get_remote_static().unwrap(), &init_static.public[..]);

    let init = init.into_transport_mode().unwrap();
    assert_eq!(init.get_remote_static().unwrap(), &resp_static.public[..]);
}

#[test]
fn missing_and_missized_keys_are_rejected_by_the_builder() {
    let params: NoiseParams = "Noise_KKnoss+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let keypair = Builder::new(params.clone()).generate_keypair().unwrap();
    let builder = || Builder::new(params.clone());

    assert_eq!(
        builder().remote_public_key(&keypair.public).unwrap().build_initiator().unwrap_err(),
        Error::Prereq(Prerequisite::LocalPrivateKey)
    );
    assert_eq!(
        builder().local_private_key(&keypair.private).unwrap().build_initiator().unwrap_err(),
        Error::Prereq(Prerequisite::RemotePublicKey)
    );
    let build = |private: &[u8], public: &[u8]| {
        builder()
            .local_private_key(private)
            .unwrap()
            .remote_public_key(public)
            .unwrap()
            .build_initiator()
    };
    assert!(build(&keypair.private, &keypair.public).is_ok());
    for (private, public) in [
        (&keypair.private[1..], &keypair.public[..]),
        (&keypair.private[..], &keypair.public[1..]),
        // An X25519 key pair is not an ML-KEM one.
        (&[1_u8; 32][..], &keypair.public[..]),
        (&keypair.private[..], &[1_u8; 32][..]),
    ] {
        assert_eq!(build(private, public).unwrap_err(), Error::Init(InitStage::ValidateKeyLengths));
    }
}

#[test]
fn a_failed_read_can_be_retried() {
    // X1X1's second message is "<- ekem, s": a failed read must not leave a half-read remote
    // static key behind, and the same message must still be readable afterwards.
    let params: NoiseParams = "Noise_X1X1mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    let len = init.write_message(b"one", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();
    let len = resp.write_message(b"two", &mut buf).unwrap();

    let mut tampered = buf[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(init.read_message(&tampered, &mut out).unwrap_err(), Error::Decrypt);
    assert!(init.get_remote_static().is_none());
    assert!(!init.is_my_turn());

    let out_len = init.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(&out[..out_len], b"two");
    assert!(init.get_remote_static().is_some());
}

#[test]
fn a_failed_write_can_be_retried() {
    let params: NoiseParams = "Noise_NNmlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    // Room for the public key, but not for the payload.
    assert_eq!(init.write_message(b"hello", &mut buf[..KEY_768 + 2]).unwrap_err(), Error::Input);
    let len = init.write_message(b"hello", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();

    // Room for part of the ciphertext only.
    assert_eq!(resp.write_message(b"hello", &mut buf[..100]).unwrap_err(), Error::Input);
    let len = resp.write_message(b"hello", &mut buf).unwrap();
    let out_len = init.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(&out[..out_len], b"hello");
    assert_eq!(init.get_handshake_hash(), resp.get_handshake_hash());
}

#[test]
fn truncated_messages_are_rejected() {
    let params: NoiseParams = "Noise_NKpsk0+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[3_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    // -> psk, r, e, skem, then the payload.
    let len = init.write_message(b"", &mut buf).unwrap();
    assert_eq!(len, NONCE + KEY_768 + (CT_768 + TAG) + TAG);
    for cut in [0, NONCE - 1, NONCE + KEY_768 - 1, NONCE + KEY_768 + CT_768, len - 1] {
        assert!(resp.read_message(&buf[..cut], &mut out).is_err(), "cut at {cut}");
    }
    resp.read_message(&buf[..len], &mut out).unwrap();
}

#[test]
fn tampered_messages_are_rejected() {
    let params: NoiseParams = "Noise_NKmlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    // Flip one bit in each part of message 1 in turn: e, skem ciphertext, payload.
    for offset in [0, KEY_768, KEY_768 + CT_768, KEY_768 + CT_768 + 20] {
        let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
        let len = init.write_message(b"hello", &mut buf).unwrap();
        buf[offset] ^= 1;
        assert!(resp.read_message(&buf[..len], &mut out).is_err(), "offset {offset}");
    }

    // A tampered ekem ciphertext in message 2. ML-KEM decapsulation does not fail, so the error
    // comes from the AEAD check on the payload.
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let len = init.write_message(b"hello", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();
    let len = resp.write_message(b"hello", &mut buf).unwrap();
    buf[5] ^= 1;
    assert_eq!(init.read_message(&buf[..len], &mut out).unwrap_err(), Error::Decrypt);
}

#[test]
fn invalid_public_keys_are_rejected() {
    let params: NoiseParams = "Noise_NKmlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();

    // A static key whose first coefficient is 0xFFF, which is not less than q = 3329.
    let mut bad = resp_static.public.clone();
    bad[0] = 0xFF;
    bad[1] |= 0x0F;
    assert_eq!(
        Builder::new(params.clone())
            .remote_public_key(&bad)
            .unwrap()
            .build_initiator()
            .unwrap_err(),
        Error::Kem
    );
    // The same in the last coefficient, which is the second of its three bytes.
    let mut bad = resp_static.public.clone();
    bad[KEY_768 - 32 - 2] |= 0xF0;
    bad[KEY_768 - 32 - 1] = 0xFF;
    assert_eq!(
        Builder::new(params.clone())
            .remote_public_key(&bad)
            .unwrap()
            .build_initiator()
            .unwrap_err(),
        Error::Kem
    );

    // An ephemeral key with an unreduced coefficient, received in message 1.
    let mut init = Builder::new(params.clone())
        .remote_public_key(&resp_static.public)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut resp = Builder::new(params)
        .local_private_key(&resp_static.private)
        .unwrap()
        .build_responder()
        .unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let len = init.write_message(b"", &mut buf).unwrap();
    buf[0] = 0xFF;
    buf[1] |= 0x0F;
    assert_eq!(resp.read_message(&buf[..len], &mut out).unwrap_err(), Error::Kem);
}

#[test]
fn an_invalid_static_key_in_a_message_is_rejected() {
    // NX1: -> e / <- ekem, s. The static key is encrypted, so only the responder itself can
    // send a bad one. Its coefficients cannot be set through the builder, so check instead that
    // one the initiator cannot decrypt is refused before it is stored.
    let params: NoiseParams = "Noise_NX1mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let len = init.write_message(b"", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();
    let len = resp.write_message(b"", &mut buf).unwrap();
    buf[CT_768] ^= 1;
    assert_eq!(init.read_message(&buf[..len], &mut out).unwrap_err(), Error::Decrypt);
    assert!(init.get_remote_static().is_none());
}

#[cfg(feature = "use-curve25519")]
#[test]
fn low_order_dh_points_are_rejected_in_a_hybrid() {
    // The all-zero X25519 public key forces an all-zero DH output.
    let params: NoiseParams = "Noise_NNmlkem_MLKEM768+25519_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let len = init.write_message(b"", &mut buf).unwrap();
    buf[KEY_768..KEY_768 + 32].fill(0);
    // The ML-KEM half is checked on receipt. The DH half fails at the encapsulation.
    resp.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(resp.write_message(b"", &mut buf).unwrap_err(), Error::Dh);

    // And in the DH half of a ciphertext, which fails the decapsulation.
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let len = init.write_message(b"", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();
    let len = resp.write_message(b"", &mut buf).unwrap();
    buf[CT_768..CT_768 + 32].fill(0);
    assert_eq!(init.read_message(&buf[..len], &mut out).unwrap_err(), Error::Dh);
}

#[test]
fn the_nonce_changes_every_handshake() {
    // With a PSK in the first message, two handshakes that share every key still differ in the
    // 16-byte nonce, so the first encryption never repeats a key.
    let params: NoiseParams = "Noise_NNpsk0+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let ephemeral = [7_u8; 64];
    let psk = [9_u8; 32];
    let first_message = || {
        let mut init = Builder::new(params.clone())
            .psk(0, &psk)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&ephemeral)
            .build_initiator()
            .unwrap();
        let mut buf = vec![0_u8; 65535];
        let len = init.write_message(b"same payload", &mut buf).unwrap();
        buf[..len].to_vec()
    };
    let (a, b) = (first_message(), first_message());
    assert_ne!(a[..NONCE], b[..NONCE], "nonces");
    assert_eq!(a[NONCE..NONCE + KEY_768], b[NONCE..NONCE + KEY_768], "fixed ephemeral keys");
    assert_ne!(a[NONCE + KEY_768..], b[NONCE + KEY_768..], "encrypted payloads");
}

#[test]
fn a_later_psk_gets_a_fresh_nonce_too() {
    // X1Npsk3: -> e / <- ekem / -> s, psk, r / <- skem. Two initiators with the same keys read
    // the same second message, so they hold the same chaining key when they reach the psk. The
    // nonce is all that keeps the key of the third message's payload from repeating.
    let params: NoiseParams = "Noise_X1Npsk3+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let (ephemeral, psk) = ([7_u8; 64], [9_u8; 32]);
    let initiator = || {
        Builder::new(params.clone())
            .psk(3, &psk)
            .unwrap()
            .local_private_key(&init_static.private)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&ephemeral)
            .build_initiator()
            .unwrap()
    };
    let mut resp = Builder::new(params.clone()).psk(3, &psk).unwrap().build_responder().unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    let (mut a, mut b) = (initiator(), initiator());
    let len = a.write_message(&[], &mut buf).unwrap();
    let first = buf[..len].to_vec();
    let len = b.write_message(&[], &mut buf).unwrap();
    assert_eq!(first, buf[..len], "fixed ephemeral keys");
    resp.read_message(&first, &mut out).unwrap();
    let len = resp.write_message(&[], &mut buf).unwrap();
    let second = buf[..len].to_vec();

    let mut third_message = |init: &mut HandshakeState| {
        init.read_message(&second, &mut out).unwrap();
        let len = init.write_message(b"same payload", &mut buf).unwrap();
        buf[..len].to_vec()
    };
    let (a, b) = (third_message(&mut a), third_message(&mut b));
    // The static key is encrypted before the psk, under the same key both times.
    let s_len = KEY_768 + TAG;
    assert_eq!(a[..s_len], b[..s_len], "encrypted static keys");
    assert_ne!(a[s_len..s_len + NONCE], b[s_len..s_len + NONCE], "nonces");
    assert_ne!(a[s_len + NONCE..], b[s_len + NONCE..], "encrypted payloads");
}

#[test]
fn a_missing_psk_is_reported() {
    let params: NoiseParams = "Noise_NNpsk0+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let mut init = Builder::new(params).build_initiator().unwrap();
    let mut buf = vec![0_u8; 65535];
    assert_eq!(
        init.write_message(b"", &mut buf).unwrap_err(),
        Error::State(snow::error::StateProblem::MissingPsk)
    );
}

#[cfg(feature = "use-curve25519")]
#[test]
fn plain_noise_is_unchanged_by_the_feature() {
    // The classic path shares its buffers with the "mlkem" one, which enlarges them.
    let params: NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[4_u8; 32]);
    let sizes: Vec<usize> = run_handshake(&mut init, &mut resp).iter().map(Vec::len).collect();
    // With a PSK, `e` is mixed into the key, so even the first payload is encrypted.
    assert_eq!(sizes, [32 + (9 + TAG), 32 + (32 + TAG) + (9 + TAG), (32 + TAG) + (9 + TAG)]);
    assert_eq!(init.get_remote_static().unwrap().len(), 32);
}

/// ML-KEM is enough on its own, and a DH function that was left out is reported.
#[cfg(not(any(feature = "use-curve25519", feature = "ring-resolver")))]
#[test]
fn a_missing_dh_function_is_reported() {
    for name in
        ["Noise_NN_25519_ChaChaPoly_SHA256", "Noise_NNmlkem_MLKEM768+25519_ChaChaPoly_SHA256"]
    {
        let error = Builder::new(name.parse().unwrap()).build_initiator().unwrap_err();
        assert_eq!(error, Error::Init(InitStage::GetDhImpl), "{name}");
    }
}
