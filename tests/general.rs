#![cfg(feature = "std")]
#![cfg(any(feature = "default-resolver-crypto", feature = "ring-accelerated"))]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::shadow_reuse)]
#![allow(non_snake_case)]

use hex::FromHex;
use snow::{Builder, Error};

use snow::params::*;
use x25519_dalek as x25519;

type TestResult = Result<(), Box<dyn core::error::Error>>;

#[allow(clippy::cast_possible_truncation)]
fn get_inc_key(start: u8) -> [u8; 32] {
    let mut k = [0_u8; 32];
    for i in 0_u8..32 {
        k[usize::from(i)] = start + i;
    }
    k
}

#[test]
fn test_protocol_name() -> TestResult {
    let protocol_spec: NoiseParams = "Noise_NK_25519_ChaChaPoly_BLAKE2s".parse()?;

    assert_eq!(protocol_spec.base, BaseChoice::Noise);
    assert_eq!(protocol_spec.handshake.pattern, HandshakePattern::NK);
    assert_eq!(protocol_spec.cipher, CipherChoice::ChaChaPoly);
    assert_eq!(protocol_spec.hash, HashChoice::Blake2s);

    let protocol_spec: Result<NoiseParams, _> = "Noise_NK_25519_ChaChaPoly_FAKE2X".parse();
    assert!(protocol_spec.is_err(), "invalid protocol was parsed inaccurately");

    let protocol_spec: Result<NoiseParams, _> = "Noise_NK_25519_ChaChaPoly".parse();
    assert!(protocol_spec.is_err(), "invalid protocol was parsed inaccurately");
    Ok(())
}

#[test]
fn test_noise_state_change() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    assert!(h_i.is_handshake_finished());
    assert!(h_r.is_handshake_finished());
    let _ = h_i.into_transport_mode()?;
    let _ = h_r.into_transport_mode()?;
    Ok(())
}

#[test]
fn test_sanity_chachapoly_session() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_sanity_aesgcm_session() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_AESGCM_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_Npsk0_chachapoly_expected_value() -> TestResult {
    let params: NoiseParams = "Noise_Npsk0_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params)
        .remote_public_key(&x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES))?
        .psk(0, &get_inc_key(1))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(32))
        .build_initiator()?;

    let mut buf = [0_u8; 200];
    let len = h_i.write_message(&[], &mut buf)?;
    assert_eq!(len, 48);

    let expected = Vec::<u8>::from_hex(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254deb8a4f6190117dea09aad7546a4658c",
    )?;

    println!("\nreality:  {}", hex::encode(&buf[..len]));
    println!("expected: {}", hex::encode(&expected));
    assert_eq!(&buf[..len], &expected[..]);
    Ok(())
}

#[test]
fn test_Npsk0_aesgcm_expected_value() -> TestResult {
    let params: NoiseParams = "Noise_Npsk0_25519_AESGCM_SHA256".parse()?;
    let mut h_i = Builder::new(params)
        .remote_public_key(&x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES))?
        .psk(0, &get_inc_key(1))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(32))
        .build_initiator()?;

    let mut buf = [0_u8; 200];
    let len = h_i.write_message(&[], &mut buf)?;
    assert_eq!(len, 48);

    let expected = Vec::<u8>::from_hex(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662542044ae563929068930dcf04674526cb9",
    )?;

    println!("\nreality:  {}", hex::encode(&buf[..len]));
    println!("expected: {}", hex::encode(&expected));
    assert_eq!(&buf[..len], &expected[..]);
    Ok(())
}

#[test]
fn test_Npsk0_expected_value() -> TestResult {
    let params: NoiseParams = "Noise_Npsk0_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params)
        .remote_public_key(&x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES))?
        .psk(0, &get_inc_key(1))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(32))
        .build_initiator()?;

    let mut buf = [0_u8; 200];
    let len = h_i.write_message(&[], &mut buf)?;
    assert_eq!(len, 48);

    let expected = Vec::<u8>::from_hex(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254deb8a4f6190117dea09aad7546a4658c",
    )?;

    println!("\nreality:  {}", hex::encode(&buf[..len]));
    println!("expected: {}", hex::encode(&expected));
    assert_eq!(&buf[..len], &expected[..]);
    Ok(())
}

#[test]
fn test_Xpsk0_expected_value() -> TestResult {
    let params: NoiseParams = "Noise_Xpsk0_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params)
        .local_private_key(&get_inc_key(0))?
        .remote_public_key(&x25519::x25519(get_inc_key(32), x25519::X25519_BASEPOINT_BYTES))?
        .psk(0, &get_inc_key(1))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(64))
        .build_initiator()?;

    let mut buf = [0_u8; 200];
    let len = h_i.write_message(&[], &mut buf)?;
    assert_eq!(len, 96);

    let expected = Vec::<u8>::from_hex(
        "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ad51eef529db0dd9127d4aa59a9183e118337d75a4e55e7e00f85c3d20ede536dd0112eec8c3b2a514018a90ab685b027dd24aa0c70b0c0f00524cc23785028b9",
    )?;

    println!("\nreality:  {}", hex::encode(&buf[..len]));
    println!("expected: {}", hex::encode(&expected));
    assert_eq!(&buf[..len], &expected[..]);
    Ok(())
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-pqcrypto-kyber1024")]
fn test_NNhfs_sanity_session() -> TestResult {
    // Due to how PQClean is implemented, we cannot do deterministic testing of the protocol.
    // Instead, we will see if the protocol runs smoothly.
    let params: NoiseParams = "Noise_NNhfs_25519+Kyber1024_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 4096];
    let mut buffer_out = [0_u8; 4096];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-ml-kem")]
fn test_NNhfs_mlkem768_sanity_session() -> TestResult {
    // ml-kem keygen is non-deterministic, so just run a full session.
    let params: NoiseParams = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 4096];
    let mut buffer_out = [0_u8; 4096];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-ml-kem")]
fn test_XXhfs_mlkem768_session() -> TestResult {
    // XX with hybrid forward secrecy: X25519 static-key auth, ML-KEM-768 KEM.
    let params: NoiseParams = "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone())
        .local_private_key(&get_inc_key(0))?
        .build_initiator()?;
    let mut h_r = Builder::new(params)
        .local_private_key(&get_inc_key(1))?
        .build_responder()?;

    let mut buffer_msg = [0_u8; 4096];
    let mut buffer_out = [0_u8; 4096];

    // XX is a three-message handshake.
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // And the reverse direction.
    let len = h_r.write_message(b"acknowledged", &mut buffer_msg)?;
    let len = h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"acknowledged");
    Ok(())
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-ml-kem")]
fn test_XXhfs_mlkem1024_session() -> TestResult {
    // XX with hybrid forward secrecy: X25519 static-key auth, ML-KEM-1024 KEM.
    let params: NoiseParams = "Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone())
        .local_private_key(&get_inc_key(0))?
        .build_initiator()?;
    let mut h_r = Builder::new(params)
        .local_private_key(&get_inc_key(1))?
        .build_responder()?;

    let mut buffer_msg = [0_u8; 8192];
    let mut buffer_out = [0_u8; 8192];

    // XX is a three-message handshake.
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // And the reverse direction.
    let len = h_r.write_message(b"acknowledged", &mut buffer_msg)?;
    let len = h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"acknowledged");
    Ok(())
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-ml-kem")]
fn test_IKhfs_mlkem768_session() -> TestResult {
    // IK with hybrid forward secrecy: the responder's static key is known in
    // advance, so the initiator's identity goes out encrypted in message one.
    let params: NoiseParams = "Noise_IKhfs_25519+MLKEM768_ChaChaPoly_SHA256".parse()?;
    let initiator_public = x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES);
    let responder_public = x25519::x25519(get_inc_key(1), x25519::X25519_BASEPOINT_BYTES);
    let mut h_i = Builder::new(params.clone())
        .local_private_key(&get_inc_key(0))?
        .remote_public_key(&responder_public)?
        .build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&get_inc_key(1))?.build_responder()?;

    let mut buffer_msg = [0_u8; 4096];
    let mut buffer_out = [0_u8; 4096];

    // IK is a two-message handshake.
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    assert_eq!(h_r.get_remote_static(), Some(&initiator_public[..]));

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // And the reverse direction.
    let len = h_r.write_message(b"acknowledged", &mut buffer_msg)?;
    let len = h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"acknowledged");
    Ok(())
}

#[test]
fn test_XXpsk0_expected_value() -> TestResult {
    let params: NoiseParams = "Noise_XXpsk0_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone())
        .local_private_key(&get_inc_key(0))?
        .remote_public_key(&x25519::x25519(get_inc_key(1), x25519::X25519_BASEPOINT_BYTES))?
        .prologue(&[1_u8, 2, 3])?
        .psk(0, &get_inc_key(4))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(32))
        .build_initiator()?;
    let mut h_r = Builder::new(params)
        .local_private_key(&get_inc_key(1))?
        .remote_public_key(&x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES))?
        .prologue(&[1_u8, 2, 3])?
        .psk(0, &get_inc_key(4))?
        .fixed_ephemeral_key_for_testing_only(&get_inc_key(33))
        .build_responder()?;

    let mut buf = [0_u8; 1024];
    let mut buf2 = [0_u8; 1024];

    let len = h_i.write_message(b"abc", &mut buf)?;
    assert_eq!(len, 51);
    let len = h_r.read_message(&buf[..len], &mut buf2)?;
    assert_eq!(&buf2[..len], b"abc");

    let len = h_r.write_message(b"defg", &mut buf)?;
    assert_eq!(len, 100);
    let len = h_i.read_message(&buf[..len], &mut buf2)?;
    assert_eq!(&buf2[..len], b"defg");

    let len = h_i.write_message(&[], &mut buf)?;
    assert_eq!(len, 64);
    let len = h_r.read_message(&buf[..len], &mut buf2)?;
    assert_eq!(len, 0);

    let expected = Vec::<u8>::from_hex(
        "072b7bbd237ac602c4aa938db36998f31ca4750752d1758d59850c627d0bdbc51205592c3baa101b4a31f062695b7c1dbee99d5123fbd2ad03052078c570e028",
    )?;
    println!("\nreality:  {}", hex::encode(&buf[..64]));
    println!("expected: {}", hex::encode(&expected));
    assert_eq!(&buf[..64], &expected[..]);
    Ok(())
}

#[test]
fn test_NNpsk0_sanity_session() -> TestResult {
    let params: NoiseParams = "Noise_NNpsk0_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).psk(0, &[32_u8; 32])?.build_initiator()?;
    let mut h_r = Builder::new(params).psk(0, &[32_u8; 32])?.build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_XXpsk3_sanity_session() -> TestResult {
    let params: NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_SHA256".parse()?;
    let b_i = Builder::new(params.clone());
    let b_r = Builder::new(params);
    let static_i = b_i.generate_keypair()?;
    let static_r = b_r.generate_keypair()?;
    let mut h_i = b_i
        .psk(3, &[32_u8; 32])?
        .local_private_key(&static_i.private)?
        .remote_public_key(&static_r.public)?
        .build_initiator()?;
    let mut h_r = b_r
        .psk(3, &[32_u8; 32])?
        .local_private_key(&static_r.private)?
        .remote_public_key(&static_i.public)?
        .build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_i.write_message(b"hij", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
#[cfg(feature = "use-blake3")]
fn test_sanity_blake3_session() -> TestResult {
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE3".parse()?;
    assert_eq!(params.hash, HashChoice::Blake3);
    let mut h_i =
        Builder::new(params.clone()).local_private_key(&get_inc_key(0))?.build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&get_inc_key(1))?.build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(h_i.get_handshake_hash(), h_r.get_handshake_hash());

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
#[cfg(all(feature = "risky-raw-split", feature = "use-chacha20poly1305"))]
fn test_raw_split_matches_transport_keys() -> TestResult {
    use snow::resolvers::{CryptoResolver, DefaultResolver};

    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    // Both sides derive the same pair, in spec order (initiator->responder key first).
    let (k1, k2) = h_i.dangerously_get_raw_split();
    assert_eq!((k1, k2), h_r.dangerously_get_raw_split());
    assert_ne!(k1, k2);

    // The raw keys must be the ones transport mode actually uses.
    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;
    let mut cipher = DefaultResolver
        .resolve_cipher(&CipherChoice::ChaChaPoly)
        .ok_or("ChaChaPoly not available from DefaultResolver")?;

    let len = h_i.write_message(b"initiator to responder", &mut buffer_msg)?;
    cipher.set(&k1);
    let len = cipher.decrypt(0, &[], &buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"initiator to responder");

    let len = h_r.write_message(b"responder to initiator", &mut buffer_msg)?;
    cipher.set(&k2);
    let len = cipher.decrypt(0, &[], &buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"responder to initiator");
    Ok(())
}

#[test]
fn test_rekey() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    // test message initiator->responder before rekeying initiator
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // rekey outgoing on initiator
    h_i.rekey_outgoing();
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    assert!(h_r.read_message(&buffer_msg[..len], &mut buffer_out).is_err());
    h_r.set_receiving_nonce(h_i.sending_nonce());

    // rekey incoming on responder
    h_r.rekey_incoming();
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // rekey outgoing on responder
    h_r.rekey_outgoing();
    let len = h_r.write_message(b"hack the planet", &mut buffer_msg)?;
    assert!(h_i.read_message(&buffer_msg[..len], &mut buffer_out).is_err());
    h_i.set_receiving_nonce(h_r.sending_nonce());

    // rekey incoming on initiator
    h_i.rekey_incoming();
    let len = h_r.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_rekey_manually() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];

    // Do a handshake, and transition to stateful transport mode.
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    // test sanity message initiator->responder before rekeying initiator
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // rekey initiator-side initiator key to K1 without rekeying the responder,
    // expecting a decryption failure.
    //
    // The message *should* have failed to read, so we also force nonce re-sync.
    h_i.rekey_manually(Some(&[1_u8; 32]), None);
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    assert!(h_r.read_message(&buffer_msg[..len], &mut buffer_out).is_err());
    h_r.set_receiving_nonce(h_i.sending_nonce());

    // rekey responder-side responder key to K1, expecting a successful decryption.
    h_r.rekey_manually(Some(&[1_u8; 32]), None);
    let len = h_i.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    // rekey responder-side responder key to K1 without rekeying the initiator,
    // expecting a decryption failure.
    //
    // The message *should* have failed to read, so we also force nonce re-sync.
    h_r.rekey_manually(None, Some(&[1_u8; 32]));
    let len = h_r.write_message(b"hack the planet", &mut buffer_msg)?;
    assert!(h_i.read_message(&buffer_msg[..len], &mut buffer_out).is_err());
    h_i.set_receiving_nonce(h_r.sending_nonce());

    // rekey intiator-side responder key to K1, expecting a successful decryption.
    h_i.rekey_manually(None, Some(&[1_u8; 32]));
    let len = h_r.write_message(b"hack the planet", &mut buffer_msg)?;
    let len = h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_handshake_message_exceeds_max_len() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params).build_initiator()?;

    let mut buffer_out = vec![0_u8; 65535 * 2].into_boxed_slice();
    assert!(h_i.write_message(&vec![0_u8; 65530].into_boxed_slice(), &mut buffer_out).is_err());
    Ok(())
}

#[test]
fn test_handshake_message_undersized_output_buffer() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params).build_initiator()?;

    let mut buffer_out = [0_u8; 200];
    assert!(h_i.write_message(&[0_u8; 400], &mut buffer_out).is_err());
    Ok(())
}

#[test]
fn test_handshake_message_receive_oversized_message() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = vec![0_u8; 100_000].into_boxed_slice();
    let mut buffer_out = vec![0_u8; 100_000].into_boxed_slice();
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    assert_eq!(Error::Input, h_r.read_message(&buffer_msg, &mut buffer_out).unwrap_err());
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let h_i = h_i.into_stateless_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(0, b"hack the planet", &mut buffer_msg)?;
    assert_eq!(Error::Input, h_r.read_message(&buffer_msg, &mut buffer_out).unwrap_err());
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"hack the planet", &mut buffer_msg)?;
    assert_eq!(Error::Input, h_i.read_message(0, &buffer_msg, &mut buffer_out).unwrap_err());
    let len = h_i.read_message(0, &buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");

    Ok(())
}

#[test]
fn test_transport_message_exceeds_max_len() -> TestResult {
    let params: NoiseParams = "Noise_N_25519_ChaChaPoly_SHA256".parse()?;
    let mut noise = Builder::new(params).remote_public_key(&[1_u8; 32])?.build_initiator()?;

    let mut buffer_out = vec![0_u8; 65535 * 2].into_boxed_slice();
    noise.write_message(&[0_u8; 0], &mut buffer_out)?;
    let mut noise = noise.into_transport_mode()?;
    assert!(noise.write_message(&vec![0_u8; 65534].into_boxed_slice(), &mut buffer_out).is_err());
    Ok(())
}

#[test]
fn test_transport_message_undersized_output_buffer() -> TestResult {
    let params: NoiseParams = "Noise_N_25519_ChaChaPoly_SHA256".parse()?;
    let mut noise = Builder::new(params).remote_public_key(&[1_u8; 32])?.build_initiator()?;

    let mut buffer_out = [0_u8; 200];
    noise.write_message(&[0_u8; 0], &mut buffer_out)?;
    let mut noise = noise.into_transport_mode()?;
    assert!(noise.write_message(&[0_u8; 300], &mut buffer_out).is_err());
    Ok(())
}

#[test]
fn test_oneway_initiator_enforcements() -> TestResult {
    let params: NoiseParams = "Noise_N_25519_ChaChaPoly_SHA256".parse()?;
    let mut noise = Builder::new(params).remote_public_key(&[1_u8; 32])?.build_initiator()?;

    let mut buffer_out = [0_u8; 1024];
    noise.write_message(&[0_u8; 0], &mut buffer_out)?;
    let mut noise = noise.into_transport_mode()?;
    assert!(noise.read_message(&[0_u8; 1024], &mut buffer_out).is_err());
    Ok(())
}

#[test]
fn test_oneway_responder_enforcements() -> TestResult {
    let params: NoiseParams = "Noise_N_25519_ChaChaPoly_SHA256".parse()?;
    let resp_builder = Builder::new(params.clone());
    let rpk = resp_builder.generate_keypair()?;

    let mut resp = resp_builder.local_private_key(&rpk.private)?.build_responder()?;
    let mut init = Builder::new(params).remote_public_key(&rpk.public)?.build_initiator()?;

    let mut buffer_resp = vec![0_u8; 65535].into_boxed_slice();
    let mut buffer_init = vec![0_u8; 65535].into_boxed_slice();
    let len = init.write_message(&[0_u8; 0], &mut buffer_init)?;
    resp.read_message(&buffer_init[..len], &mut buffer_resp)?;
    let mut init = init.into_transport_mode()?;
    let mut resp = resp.into_transport_mode()?;

    assert!(init.read_message(&[0_u8; 1024], &mut buffer_init).is_err());
    assert!(resp.write_message(&[0_u8; 1024], &mut buffer_resp).is_err());
    Ok(())
}

#[test]
fn test_buffer_issues() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 2];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    let res = h_r.read_message(&buffer_msg[..len], &mut buffer_out);

    assert!(res.is_err());
    Ok(())
}

#[test]
fn test_read_buffer_issues() -> TestResult {
    let params: NoiseParams = "Noise_XK_25519_ChaChaPoly_BLAKE2s".parse()?;

    let builder_r = snow::Builder::new(params.clone());
    let keypair_r = builder_r.generate_keypair()?;
    let mut h_r = builder_r.local_private_key(&keypair_r.private)?.build_responder()?;

    let builder_i = snow::Builder::new(params);
    let key_i = builder_i.generate_keypair()?.private;
    let mut h_i = builder_i
        .local_private_key(&key_i)?
        .remote_public_key(&keypair_r.public)?
        .build_initiator()?;

    let mut buffer_msg = vec![0_u8; 65535].into_boxed_slice();
    let mut buffer_out = vec![0_u8; 65535].into_boxed_slice();
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    let res = h_r.read_message(&buffer_msg[..len], &mut buffer_out);

    assert!(res.is_ok());

    let len = h_r.write_message(b"abc", &mut buffer_msg)?;
    let res = h_i.read_message(&buffer_msg[..len], &mut buffer_out);

    assert!(res.is_ok());

    let _len = h_i.write_message(b"abc", &mut buffer_msg)?;
    let res = h_r.read_message(&buffer_msg[..2], &mut buffer_out);

    assert!(res.is_err());
    Ok(())
}

#[test]
fn test_buffer_issues_encrypted_handshake() -> TestResult {
    let params: NoiseParams = "Noise_IKpsk2_25519_ChaChaPoly_SHA256".parse()?;

    let b_i = Builder::new(params.clone());
    let b_r = Builder::new(params);

    let static_i = b_i.generate_keypair()?;
    let static_r = b_r.generate_keypair()?;

    let mut h_i = b_i
        .psk(2, &[32_u8; 32])?
        .local_private_key(&static_i.private)?
        .remote_public_key(&static_r.public)?
        .build_initiator()?;
    let mut h_r = b_r
        .psk(2, &[32_u8; 32])?
        .local_private_key(&static_r.private)?
        .remote_public_key(&static_i.public)?
        .build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 2];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    let res = h_r.read_message(&buffer_msg[..len], &mut buffer_out);

    assert!(res.is_err());
    Ok(())
}

#[test]
fn test_send_trait() {
    use std::{sync::mpsc::channel, thread};

    let (tx, rx) = channel();
    thread::spawn(move || {
        let session = Builder::new("Noise_NN_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
            .build_initiator()
            .unwrap();
        tx.send(session).unwrap();
    });
    let _session = rx.recv().expect("failed to receive noise session");
}

#[test]
fn test_checkpointing() -> TestResult {
    let params: NoiseParams = "Noise_XXpsk2_25519_ChaChaPoly_SHA256".parse()?;

    let b_i = Builder::new(params.clone());
    let b_r = Builder::new(params);

    let static_i = b_i.generate_keypair()?;
    let static_r = b_r.generate_keypair()?;

    let mut h_i = b_i
        .psk(2, &[32_u8; 32])?
        .local_private_key(&static_i.private)?
        .remote_public_key(&static_r.public)?
        .build_initiator()?;
    let mut h_r = b_r
        .psk(2, &[32_u8; 32])?
        .local_private_key(&static_r.private)?
        .remote_public_key(&static_i.public)?
        .build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_bad = [0_u8; 48];

    let res = h_i.write_message(b"abc", &mut buffer_bad);
    assert!(res.is_err(), "write_message() should have failed for insufficiently-sized buffer");

    let len = h_i
        .write_message(b"abc", &mut buffer_msg)
        .expect("write_message() should have succeeded for correctly-sized buffer");

    let mut buffer_bad = [0_u8; 2];
    let mut buffer_ok = [0_u8; 200];
    let res = h_r.read_message(&buffer_msg[..len], &mut buffer_bad);
    assert!(res.is_err(), "read_message() should have failed for insufficiently-sized buffer");

    let _res = h_r
        .read_message(&buffer_msg[..len], &mut buffer_ok)
        .expect("read_message() should have succeeded");
    Ok(())
}

/// Builds an initiator/responder pair (both with static keys) and runs the
/// handshake up to, but not including, message index `stop_before`.
fn handshake_pair_until(
    params: &str,
    stop_before: usize,
) -> Result<(snow::HandshakeState, snow::HandshakeState), Box<dyn core::error::Error>> {
    let params: NoiseParams = params.parse()?;
    let mut h_i =
        Builder::new(params.clone()).local_private_key(&get_inc_key(0))?.build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&get_inc_key(1))?.build_responder()?;

    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);
    for i in 0..stop_before {
        let (w, r) = if i % 2 == 0 { (&mut h_i, &mut h_r) } else { (&mut h_r, &mut h_i) };
        let len = w.write_message(&[], &mut msg)?;
        r.read_message(&msg[..len], &mut payload)?;
    }
    Ok((h_i, h_r))
}

/// Finishes the handshake into transport mode and checks traffic flows both ways.
fn assert_transport_works(h_i: snow::HandshakeState, h_r: snow::HandshakeState) -> TestResult {
    let mut t_i = h_i.into_transport_mode()?;
    let mut t_r = h_r.into_transport_mode()?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let len = t_i.write_message(b"ping", &mut msg)?;
    let len = t_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], b"ping");

    let len = t_r.write_message(b"pong", &mut msg)?;
    let len = t_i.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], b"pong");
    Ok(())
}

/// In XX's final message (`s, se`), the `se` DH replaces the cipher key before
/// the payload is authenticated, so a tampered payload used to leave the new
/// key in place and permanently desync the responder.
#[test]
fn test_checkpointing_restores_cipher_key_after_failed_read() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_XX_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let len = h_i.write_message(b"payload", &mut msg)?;
    let mut tampered = msg[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;

    assert!(matches!(h_r.read_message(&tampered, &mut payload), Err(Error::Decrypt)));

    let len = h_r
        .read_message(&msg[..len], &mut payload)
        .expect("genuine message should be accepted after a tampered one was rejected");
    assert_eq!(&payload[..len], b"payload");
    assert!(h_r.is_handshake_finished());

    assert_transport_works(h_i, h_r)
}

/// X1N's third message is `s` with no DH after it, so decrypting `s` succeeds
/// (n -> n+1) and then the tampered payload fails under the same key.
#[test]
fn test_checkpointing_restores_cipher_nonce_after_failed_read() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_X1N_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let len = h_i.write_message(b"payload", &mut msg)?;
    let mut tampered = msg[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;

    assert!(matches!(h_r.read_message(&tampered, &mut payload), Err(Error::Decrypt)));

    let len = h_r
        .read_message(&msg[..len], &mut payload)
        .expect("genuine message should be accepted after a tampered one was rejected");
    assert_eq!(&payload[..len], b"payload");

    // <- se
    let len = h_r.write_message(&[], &mut msg)?;
    h_i.read_message(&msg[..len], &mut payload)?;

    assert_transport_works(h_i, h_r)
}

/// A failed `write_message()` must leave the handshake able to write the
/// message again. The buffer here fits XX's encrypted `s` (32 + 16 bytes) but not
/// the payload, so the failure happens after `s` was encrypted and `se` rekeyed.
#[test]
fn test_checkpointing_restores_cipher_state_after_failed_write() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_XX_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    // At least 32 bytes so the keystream-reuse check below covers the full static key.
    let secret = b"this payload must stay secret!!!";
    let s_pub = x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES);

    let mut too_small = [0_u8; 50];
    assert!(h_i.write_message(secret, &mut too_small).is_err());

    let len = h_i.write_message(secret, &mut msg)?;

    // Message 3 is enc(s) [32 + TAGLEN] || enc(payload). If the retry encrypted both
    // under the same (key, nonce), the stream cipher keystream cancels out and a
    // passive observer learns s_pub XOR payload.
    let (c_s, c_p) = (&msg[..32], &msg[48..80]);
    let leaked: Vec<u8> = c_s.iter().zip(c_p).map(|(a, b)| a ^ b).collect();
    let plain_xor: Vec<u8> = s_pub.iter().zip(secret).map(|(a, b)| a ^ b).collect();
    assert_ne!(leaked, plain_xor, "retried write reused a (key, nonce) pair");

    let len = h_r
        .read_message(&msg[..len], &mut payload)
        .expect("message written after a failed write should be readable");
    assert_eq!(&payload[..len], secret);

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_write_message_encrypted_static_without_room_for_tag() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_XX_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let mut too_small = [0_u8; 32 + 16 - 1];
    assert!(matches!(h_i.write_message(&[], &mut too_small), Err(Error::Input)));

    let len = h_i.write_message(b"payload", &mut msg)?;
    let len = h_r
        .read_message(&msg[..len], &mut payload)
        .expect("message written after a failed write should be readable");
    assert_eq!(&payload[..len], b"payload");

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_checkpointing_restores_remote_static_after_failed_read() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_XX_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);
    let s_pub = x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES);

    let len = h_i.write_message(b"payload", &mut msg)?;
    let mut tampered = msg[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;

    assert!(h_r.get_remote_static().is_none());
    assert!(matches!(h_r.read_message(&tampered, &mut payload), Err(Error::Decrypt)));
    assert!(
        h_r.get_remote_static().is_none(),
        "remote static from a rejected message should not be exposed"
    );

    h_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(h_r.get_remote_static(), Some(&s_pub[..]));

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_checkpointing_restores_remote_static_after_failed_unencrypted_read() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_IX_25519_ChaChaPoly_SHA256", 0)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);
    let s_pub = x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES);

    let len = h_i.write_message(b"some payload", &mut msg)?;

    // The payload buffer is too small, so the read fails after `e` and `s` were processed.
    let mut too_small = [0_u8; 2];
    assert!(h_r.read_message(&msg[..len], &mut too_small).is_err());
    assert!(
        h_r.get_remote_static().is_none(),
        "remote static from a rejected message should not be exposed"
    );

    let len = h_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], b"some payload");
    assert_eq!(h_r.get_remote_static(), Some(&s_pub[..]));

    let len = h_r.write_message(&[], &mut msg)?;
    h_i.read_message(&msg[..len], &mut payload)?;

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_checkpointing_preserves_preset_remote_static() -> TestResult {
    let params: NoiseParams = "Noise_KK_25519_ChaChaPoly_SHA256".parse()?;
    let s_pub_i = x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES);
    let s_pub_r = x25519::x25519(get_inc_key(1), x25519::X25519_BASEPOINT_BYTES);
    let mut h_i = Builder::new(params.clone())
        .local_private_key(&get_inc_key(0))?
        .remote_public_key(&s_pub_r)?
        .build_initiator()?;
    let mut h_r = Builder::new(params)
        .local_private_key(&get_inc_key(1))?
        .remote_public_key(&s_pub_i)?
        .build_responder()?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let len = h_i.write_message(b"payload", &mut msg)?;
    let mut tampered = msg[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;

    assert!(matches!(h_r.read_message(&tampered, &mut payload), Err(Error::Decrypt)));
    assert_eq!(h_r.get_remote_static(), Some(&s_pub_i[..]));

    h_r.read_message(&msg[..len], &mut payload)?;
    let len = h_r.write_message(&[], &mut msg)?;
    h_i.read_message(&msg[..len], &mut payload)?;

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_write_message_rejects_oversized_payload_before_encrypting() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_XX_25519_ChaChaPoly_SHA256", 2)?;
    let (mut msg, mut payload) = ([0_u8; 1024], [0_u8; 1024]);

    let oversized = vec![0x41_u8; 65535];
    let mut big_buffer = vec![0_u8; 70000];
    assert!(matches!(h_i.write_message(&oversized, &mut big_buffer), Err(Error::Input)));

    // Message 3 begins with enc(s) (32 + 16 bytes); nothing after it may have been written.
    assert!(
        big_buffer[48..].iter().all(|&b| b == 0),
        "payload was encrypted into the buffer before the length check failed"
    );

    let len = h_i.write_message(b"payload", &mut msg)?;
    let len = h_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], b"payload");

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_write_message_allows_max_len_unencrypted_message() -> TestResult {
    let (mut h_i, mut h_r) = handshake_pair_until("Noise_NN_25519_ChaChaPoly_SHA256", 0)?;
    let mut msg = vec![0_u8; 70000];
    let mut payload = vec![0_u8; 70000];

    // NN message 1 is `e` (32 bytes) + plaintext payload.
    let too_long = vec![0_u8; 65535 - 32 + 1];
    assert!(matches!(h_i.write_message(&too_long, &mut msg), Err(Error::Input)));

    let max_payload = vec![0x42_u8; 65535 - 32];
    let len = h_i.write_message(&max_payload, &mut msg)?;
    assert_eq!(len, 65535);

    let len = h_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], &max_payload[..]);
    Ok(())
}

/// Same recovery guarantee for hybrid forward secrecy: the read fails after
/// `e1` was processed (so `kem_re` is set), and a retry must still complete the
/// handshake.
#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-pqcrypto-kyber1024")]
fn test_checkpointing_hfs_failed_read_recovers() -> TestResult {
    let params: NoiseParams = "Noise_NNhfs_25519+Kyber1024_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;
    let mut msg = [0_u8; 4096];
    let mut payload = [0_u8; 4096];

    // -> e, e1
    let len = h_i.write_message(b"payload", &mut msg)?;
    let mut too_small = [0_u8; 2];
    assert!(h_r.read_message(&msg[..len], &mut too_small).is_err());
    let len = h_r.read_message(&msg[..len], &mut payload)?;
    assert_eq!(&payload[..len], b"payload");

    // <- e, ee, ekem1
    let len = h_r.write_message(&[], &mut msg)?;
    h_i.read_message(&msg[..len], &mut payload)?;

    assert_transport_works(h_i, h_r)
}

#[test]
#[cfg(feature = "hfs")]
#[cfg(feature = "use-pqcrypto-kyber1024")]
fn test_hfs_write_message_short_buffer_errors_instead_of_panicking() -> TestResult {
    const DH_LEN: usize = 32;
    const KYBER1024_PUB_LEN: usize = 1568;
    const KYBER1024_CT_LEN: usize = 1568;
    const TAG_LEN: usize = 16;

    let params: NoiseParams = "Noise_NNhfs_25519+Kyber1024_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;
    let mut msg = vec![0_u8; 4096];
    let mut payload = vec![0_u8; 4096];

    // -> e, e1 (no key yet, so e1 is not encrypted): exactly DH_LEN + KYBER1024_PUB_LEN.
    let msg1_len = DH_LEN + KYBER1024_PUB_LEN;
    for short in [KYBER1024_PUB_LEN, msg1_len - 1] {
        let mut buf = vec![0_u8; short];
        assert!(
            matches!(h_i.write_message(&[], &mut buf), Err(Error::Input)),
            "{short}-byte buffer for message 1 should be rejected"
        );
    }
    let mut exact = vec![0_u8; msg1_len];
    let len = h_i.write_message(&[], &mut exact)?;
    assert_eq!(len, msg1_len);
    h_r.read_message(&exact[..len], &mut payload)?;

    // <- e, ee, ekem1 (keyed): DH_LEN + KYBER1024_CT_LEN + TAG_LEN, then the payload tag.
    let msg2_len = DH_LEN + KYBER1024_CT_LEN + TAG_LEN + TAG_LEN;
    let ekem1_len = DH_LEN + KYBER1024_CT_LEN;
    for short in [ekem1_len, ekem1_len + TAG_LEN - 1, msg2_len - 1] {
        let mut buf = vec![0_u8; short];
        assert!(
            matches!(h_r.write_message(&[], &mut buf), Err(Error::Input)),
            "{short}-byte buffer for message 2 should be rejected"
        );
    }
    let len = h_r.write_message(&[], &mut msg)?;
    assert_eq!(len, msg2_len);
    h_i.read_message(&msg[..len], &mut payload)?;

    assert_transport_works(h_i, h_r)
}

#[test]
fn test_get_remote_static() -> TestResult {
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i =
        Builder::new(params.clone()).local_private_key(&get_inc_key(0))?.build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&get_inc_key(1))?.build_responder()?;

    let mut buf = [0_u8; 1024];
    let mut buf2 = [0_u8; 1024];

    // XX(s, rs):
    assert!(h_i.get_remote_static().is_none());
    assert!(h_r.get_remote_static().is_none());

    // -> e
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;

    assert!(h_i.get_remote_static().is_none());
    assert!(h_r.get_remote_static().is_none());

    // <- e, ee s, es
    let len = h_r.write_message(&[], &mut buf)?;
    let _ = h_i.read_message(&buf[..len], &mut buf2)?;

    assert_eq!(
        h_i.get_remote_static().unwrap(),
        &x25519::x25519(get_inc_key(1), x25519::X25519_BASEPOINT_BYTES)
    );
    assert!(h_r.get_remote_static().is_none());

    // -> s, se
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;

    assert_eq!(
        h_i.get_remote_static().unwrap(),
        &x25519::x25519(get_inc_key(1), x25519::X25519_BASEPOINT_BYTES)
    );
    assert_eq!(
        h_r.get_remote_static().unwrap(),
        &x25519::x25519(get_inc_key(0), x25519::X25519_BASEPOINT_BYTES)
    );
    Ok(())
}

#[test]
fn test_set_psk() -> TestResult {
    let params: NoiseParams = "Noise_XXpsk3_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i =
        Builder::new(params.clone()).local_private_key(&get_inc_key(0))?.build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&get_inc_key(1))?.build_responder()?;

    let mut buf = [0_u8; 1024];
    let mut buf2 = [0_u8; 1024];

    let psk = get_inc_key(3);

    // XX(s, rs):
    // -> e
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;

    // <- e, ee s, es
    let len = h_r.write_message(&[], &mut buf)?;
    let _ = h_i.read_message(&buf[..len], &mut buf2)?;

    h_i.set_psk(3, &psk)?;
    h_r.set_psk(3, &psk)?;

    // -> s, se, psk
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;
    Ok(())
}

#[test]
fn test_stateless_sanity_session() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let h_i = h_i.into_stateless_transport_mode()?;
    let h_r = h_r.into_stateless_transport_mode()?;

    let len = h_i.write_message(1337, b"hack the planet", &mut buffer_msg)?;
    let len = h_r.read_message(1337, &buffer_msg[..len], &mut buffer_out)?;
    assert_eq!(&buffer_out[..len], b"hack the planet");
    Ok(())
}

#[test]
fn test_handshake_read_oob_error() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    // This shouldn't panic, but it *should* return an error.
    let _ = h_i.read_message(&buffer_msg[..len], &mut buffer_out);
    Ok(())
}

#[test]
fn test_stateful_nonce_maxiumum_behavior() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let h_i = h_i.into_stateless_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let mut sender_nonce = u64::MAX - 2;
    let len = h_i.write_message(sender_nonce, b"xyz", &mut buffer_msg)?;

    h_r.set_receiving_nonce(sender_nonce);
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    // Simulate exhausting the nonce space for the stateful transport.
    sender_nonce += 1;
    let len = h_i.write_message(sender_nonce, b"abc", &mut buffer_msg)?;

    h_r.set_receiving_nonce(sender_nonce + 1); // u64::MAX

    // This should fail because we've simulated exhausting the nonce space, as the spec says 2^64-1 is reserved
    // and may not be used in the `CipherState` object.
    assert!(matches!(
        h_r.read_message(&buffer_msg[..len], &mut buffer_out),
        Err(snow::Error::State(snow::error::StateProblem::Exhausted))
    ));
    Ok(())
}

#[test]
fn test_stateless_nonce_maximum_behavior() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let h_i = h_i.into_stateless_transport_mode()?;
    let h_r = h_r.into_stateless_transport_mode()?;

    let max_nonce = u64::MAX;

    assert!(matches!(
        h_i.write_message(max_nonce, b"xyz", &mut buffer_msg),
        Err(snow::Error::State(snow::error::StateProblem::Exhausted))
    ));

    assert!(matches!(
        h_r.read_message(max_nonce, &buffer_msg, &mut buffer_out),
        Err(snow::Error::State(snow::error::StateProblem::Exhausted))
    ));
    Ok(())
}

#[test]
fn test_stateful_nonce_increment_behavior() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    let mut h_i = Builder::new(params.clone()).build_initiator()?;
    let mut h_r = Builder::new(params).build_responder()?;

    let mut buffer_msg = [0_u8; 200];
    let mut buffer_out = [0_u8; 200];
    let len = h_i.write_message(b"abc", &mut buffer_msg)?;
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let len = h_r.write_message(b"defg", &mut buffer_msg)?;
    h_i.read_message(&buffer_msg[..len], &mut buffer_out)?;

    let mut h_i = h_i.into_transport_mode()?;
    let mut h_r = h_r.into_transport_mode()?;

    let len = h_i.write_message(b"xyz", &mut buffer_msg)?;

    // Corrupt the message by incrementing a byte in the payload
    let mut corrupted = buffer_msg[..len].to_owned();
    corrupted[0] = corrupted[0].wrapping_add(1);

    // This should result in an error, but should not change any internal state
    assert!(h_r.read_message(&corrupted, &mut buffer_out).is_err());

    // This should now succeed as the nonce counter should have remained the same
    h_r.read_message(&buffer_msg[..len], &mut buffer_out)?;

    // This should now fail again as the nonce counter should have incremented
    assert!(h_r.read_message(&buffer_msg[..len], &mut buffer_out).is_err());
    Ok(())
}

fn is_key_length_error<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Init(snow::error::InitStage::ValidateKeyLengths)))
}

#[test]
fn test_builder_rejects_bad_local_private_key_lengths() -> TestResult {
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse()?;
    for len in [0, 31, 33, 57] {
        let key = vec![1_u8; len];
        let builder = Builder::new(params.clone()).local_private_key(&key)?;
        assert!(is_key_length_error(&builder.build_initiator()), "accepted {len}-byte private key");
        let builder = Builder::new(params.clone()).local_private_key(&key)?;
        assert!(is_key_length_error(&builder.build_responder()), "accepted {len}-byte private key");
    }
    Builder::new(params).local_private_key(&[1_u8; 32])?.build_initiator()?;
    Ok(())
}

#[test]
fn test_builder_rejects_bad_remote_public_key_lengths() -> TestResult {
    let params: NoiseParams = "Noise_NK_25519_ChaChaPoly_SHA256".parse()?;
    for len in [0, 31, 33, 56, 57] {
        let key = vec![1_u8; len];
        let builder = Builder::new(params.clone()).remote_public_key(&key)?;
        assert!(is_key_length_error(&builder.build_initiator()), "accepted {len}-byte public key");
    }
    Builder::new(params).remote_public_key(&[1_u8; 32])?.build_initiator()?;
    Ok(())
}

#[test]
fn test_builder_rejects_bad_fixed_ephemeral_key_lengths() -> TestResult {
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    for len in [0, 31, 33, 57] {
        let key = vec![1_u8; len];
        let builder = Builder::new(params.clone()).fixed_ephemeral_key_for_testing_only(&key);
        assert!(
            is_key_length_error(&builder.build_initiator()),
            "accepted {len}-byte ephemeral key"
        );
    }
    Builder::new(params).fixed_ephemeral_key_for_testing_only(&[1_u8; 32]).build_initiator()?;
    Ok(())
}

#[test]
#[cfg(feature = "use-p256")]
fn test_builder_rejects_bad_p256_key_lengths() -> TestResult {
    let params: NoiseParams = "Noise_NK_P256_ChaChaPoly_SHA256".parse()?;
    for len in [32, 64, 66] {
        let key = vec![4_u8; len];
        let builder = Builder::new(params.clone()).remote_public_key(&key)?;
        assert!(is_key_length_error(&builder.build_initiator()), "accepted {len}-byte public key");
    }

    let params: NoiseParams = "Noise_XX_P256_ChaChaPoly_SHA256".parse()?;
    for len in [0, 31, 33, 65] {
        let key = vec![1_u8; len];
        let builder = Builder::new(params.clone()).local_private_key(&key)?;
        assert!(is_key_length_error(&builder.build_initiator()), "accepted {len}-byte private key");
    }
    Ok(())
}

#[test]
#[cfg(feature = "use-p256")]
fn test_p256_transport_get_remote_static_full_length() -> TestResult {
    // P-256 public keys (65 bytes) are longer than its DH output (32 bytes); the transport-mode
    // accessors must return the full public key, not one truncated to the DH length.
    let params: NoiseParams = "Noise_XX_P256_ChaChaPoly_SHA256".parse()?;
    let keys_i = Builder::new(params.clone()).generate_keypair()?;
    let keys_r = Builder::new(params.clone()).generate_keypair()?;
    let mut h_i =
        Builder::new(params.clone()).local_private_key(&keys_i.private)?.build_initiator()?;
    let mut h_r = Builder::new(params).local_private_key(&keys_r.private)?.build_responder()?;

    let mut buf = [0_u8; 1024];
    let mut buf2 = [0_u8; 1024];
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;
    let len = h_r.write_message(&[], &mut buf)?;
    let _ = h_i.read_message(&buf[..len], &mut buf2)?;
    let len = h_i.write_message(&[], &mut buf)?;
    let _ = h_r.read_message(&buf[..len], &mut buf2)?;

    assert_eq!(keys_r.public.len(), 65);
    assert_eq!(h_i.get_remote_static(), Some(&keys_r.public[..]));
    assert_eq!(h_r.get_remote_static(), Some(&keys_i.public[..]));

    let t_i = h_i.into_transport_mode()?;
    let t_r = h_r.into_stateless_transport_mode()?;
    assert_eq!(t_i.get_remote_static(), Some(&keys_r.public[..]));
    assert_eq!(t_r.get_remote_static(), Some(&keys_i.public[..]));
    Ok(())
}

#[test]
fn test_builder_rejects_bad_key_lengths_unused_by_pattern() -> TestResult {
    // NN uses neither static key; wrong lengths must still be rejected, not ignored or panic.
    let params: NoiseParams = "Noise_NN_25519_ChaChaPoly_SHA256".parse()?;
    for len in [0, 31, 33, 57] {
        let key = vec![1_u8; len];
        let builder = Builder::new(params.clone()).remote_public_key(&key)?;
        assert!(is_key_length_error(&builder.build_initiator()), "accepted {len}-byte public key");
        let builder = Builder::new(params.clone()).local_private_key(&key)?;
        assert!(is_key_length_error(&builder.build_responder()), "accepted {len}-byte private key");
    }
    Ok(())
}
