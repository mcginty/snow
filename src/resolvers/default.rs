#[cfg(not(feature = "std"))]
use alloc::boxed::Box;

// DH
#[cfg(feature = "use-curve25519")]
use curve25519_dalek::montgomery::MontgomeryPoint;

// Hashes
#[cfg(feature = "use-blake2")]
use blake2::{Blake2b, Blake2b512, Blake2s, Blake2s256, Digest as BlakeDigest};
#[cfg(feature = "use-sha2")]
#[allow(unused)]
// `blake2` and `sha2` both try to export `digest::Digest`.
// We will import those with different aliases to prevent name clashes.
use sha2::{Digest as ShaDigest, Sha256, Sha512};

// Ciphers
#[cfg(feature = "use-chacha20poly1305")]
use chacha20poly1305::ChaCha20Poly1305;
#[cfg(feature = "use-xchacha20poly1305")]
use chacha20poly1305::XChaCha20Poly1305;

#[cfg(all(
    not(feature = "use-aes-gcm"),
    any(feature = "use-chacha20poly1305", feature = "use-xchacha20poly1305")
))]
use chacha20poly1305::{KeyInit as _, aead::AeadInOut as _};

#[cfg(feature = "use-aes-gcm")]
use aes_gcm::{Aes256Gcm, KeyInit as _, aead::AeadInOut as _};

// KEMs
#[cfg(feature = "use-mlkem")]
use libcrux_ml_kem::{mlkem768, mlkem1024};

use super::CryptoResolver;
#[cfg(any(
    feature = "use-aes-gcm",
    feature = "use-chacha20poly1305",
    feature = "use-xchacha20poly1305"
))]
use crate::constants::TAGLEN;
use crate::{
    Error,
    constants::CIPHERKEYLEN,
    params::{CipherChoice, DHChoice, HashChoice},
    types::{Cipher, Dh, Hash, Random},
};
#[cfg(feature = "mlkem")]
use crate::{params::KemChoice, types::Kem};

// NB: Intentionally private so RNG details aren't leaked into
// the public API.
#[cfg(feature = "use-getrandom")]
struct OsRng;

#[cfg(feature = "use-getrandom")]
impl Random for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(dest).map_err(|_| Error::Rng)
    }
}

/// The default resolver provided by snow. This resolver is designed to
/// support as many of the Noise spec primitives as possible with
/// pure-Rust (or nearly pure-Rust) implementations.
#[allow(clippy::module_name_repetitions)]
#[derive(Default)]
pub struct DefaultResolver;

impl CryptoResolver for DefaultResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        #[cfg(feature = "use-getrandom")]
        {
            Some(Box::new(OsRng))
        }
        #[cfg(not(feature = "use-getrandom"))]
        {
            None
        }
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match *choice {
            #[cfg(feature = "use-curve25519")]
            DHChoice::Curve25519 => Some(Box::<Dh25519>::default()),
            DHChoice::Curve448 => None,
            #[cfg(feature = "p256")]
            DHChoice::P256 => Some(Box::<P256>::default()),
            #[cfg(feature = "p521")]
            DHChoice::P521 => Some(Box::<P521>::default()),
            #[cfg(feature = "mlkem")]
            DHChoice::NoDh => None,
        }
    }

    #[allow(unreachable_patterns)]
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        match *choice {
            #[cfg(feature = "use-sha2")]
            HashChoice::SHA256 => Some(Box::<HashSHA256>::default()),
            #[cfg(feature = "use-sha2")]
            HashChoice::SHA512 => Some(Box::<HashSHA512>::default()),
            #[cfg(feature = "use-blake2")]
            HashChoice::Blake2s => Some(Box::<HashBLAKE2s>::default()),
            #[cfg(feature = "use-blake2")]
            HashChoice::Blake2b => Some(Box::<HashBLAKE2b>::default()),
            #[cfg(feature = "use-blake3")]
            HashChoice::Blake3 => Some(Box::<HashBlake3>::default()),
            _ => None,
        }
    }

    #[allow(unreachable_patterns)]
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match *choice {
            #[cfg(feature = "use-chacha20poly1305")]
            CipherChoice::ChaChaPoly => Some(Box::<CipherChaChaPoly>::default()),
            #[cfg(feature = "use-xchacha20poly1305")]
            CipherChoice::XChaChaPoly => Some(Box::new(CipherXChaChaPoly::default())),
            #[cfg(feature = "use-aes-gcm")]
            CipherChoice::AESGCM => Some(Box::<CipherAesGcm>::default()),
            _ => None,
        }
    }

    #[cfg(feature = "mlkem")]
    #[allow(unreachable_patterns)]
    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        match *choice {
            #[cfg(feature = "use-mlkem")]
            KemChoice::MlKem768 => Some(Box::<KemMlKem768>::default()),
            #[cfg(feature = "use-mlkem")]
            KemChoice::MlKem1024 => Some(Box::<KemMlKem1024>::default()),
            _ => None,
        }
    }
}

/// Wraps x25519-dalek.
#[cfg(feature = "use-curve25519")]
#[derive(Default)]
struct Dh25519 {
    privkey: [u8; 32],
    pubkey: [u8; 32],
}

/// Wraps p256
#[cfg(feature = "p256")]
#[derive(Default)]
struct P256 {
    privkey: [u8; 32],
    pubkey: p256::Sec1Point,
}

/// Wraps p521.
///
/// Public keys and DH outputs use the RFC 6090 x-coordinate-only representation
/// (66-byte big-endian), as specified for "P521" by the
/// [Noise MLKEM extension](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md).
#[cfg(feature = "p521")]
struct P521 {
    privkey: [u8; P521_LEN],
    pubkey: [u8; P521_LEN],
}

/// Length of a P-521 scalar, field element, x-coordinate public key and DH output.
#[cfg(feature = "p521")]
const P521_LEN: usize = 66;

#[cfg(feature = "p521")]
impl Default for P521 {
    fn default() -> Self {
        Self { privkey: [0_u8; P521_LEN], pubkey: [0_u8; P521_LEN] }
    }
}

/// Wraps `aes-gcm`'s AES256-GCM implementation.
#[cfg(feature = "use-aes-gcm")]
#[derive(Default)]
struct CipherAesGcm {
    key: [u8; CIPHERKEYLEN],
}

/// Wraps `chacha20_poly1305_aead`'s `ChaCha20Poly1305` implementation.
#[cfg(feature = "use-chacha20poly1305")]
#[derive(Default)]
struct CipherChaChaPoly {
    key: [u8; CIPHERKEYLEN],
}

/// Wraps `chachapoly1305`'s XChaCha20Poly1305 implementation.
#[cfg(feature = "use-xchacha20poly1305")]
#[derive(Default)]
struct CipherXChaChaPoly {
    key: [u8; CIPHERKEYLEN],
}

/// Wraps `RustCrypto`'s SHA-256 implementation.
#[cfg(feature = "use-sha2")]
#[derive(Default)]
struct HashSHA256 {
    hasher: Sha256,
}

/// Wraps `RustCrypto`'s SHA-512 implementation.
#[cfg(feature = "use-sha2")]
#[derive(Default)]
struct HashSHA512 {
    hasher: Sha512,
}

/// Wraps `blake2-rfc`'s implementation.
#[cfg(feature = "use-blake2")]
#[derive(Default)]
struct HashBLAKE2b {
    hasher: Blake2b512,
}

/// Wraps `blake2-rfc`'s implementation.
#[cfg(feature = "use-blake2")]
#[derive(Default)]
struct HashBLAKE2s {
    hasher: Blake2s256,
}

/// Wraps `blake3`'s implementation
#[cfg(feature = "use-blake3")]
#[derive(Default)]
struct HashBlake3 {
    hasher: blake3::Hasher,
}

#[cfg(feature = "use-curve25519")]
impl Dh25519 {
    fn derive_pubkey(&mut self) {
        let point = MontgomeryPoint::mul_base_clamped(self.privkey);
        self.pubkey = point.to_bytes();
    }
}

#[cfg(feature = "use-curve25519")]
impl Dh for Dh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut bytes = [0_u8; CIPHERKEYLEN];
        copy_slices!(privkey, bytes);
        self.privkey = bytes;
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        let mut bytes = [0_u8; CIPHERKEYLEN];
        rng.try_fill_bytes(&mut bytes)?;
        self.privkey = bytes;
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let mut pubkey_owned = [0_u8; CIPHERKEYLEN];
        assert!(pubkey.len() >= 32, "invalid public key length passed into dh function");
        copy_slices!(&pubkey[..32], pubkey_owned);
        let result = MontgomeryPoint(pubkey_owned).mul_clamped(self.privkey).to_bytes();
        copy_slices!(result, out);
        Ok(())
    }
}

#[cfg(feature = "p256")]
impl P256 {
    fn derive_pubkey(&mut self) {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let secret_key = p256::SecretKey::from_bytes(&self.privkey.into()).unwrap();
        let public_key = secret_key.public_key();
        let encoded_pub = public_key.to_sec1_point(false);
        self.pubkey = encoded_pub;
    }
}

#[cfg(feature = "p256")]
impl Dh for P256 {
    fn name(&self) -> &'static str {
        "P256"
    }

    fn pub_len(&self) -> usize {
        65 // Uncompressed SEC-1 encoding
    }

    fn priv_len(&self) -> usize {
        32 // Scalar
    }

    fn dh_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut bytes = [0_u8; 32];
        copy_slices!(privkey, bytes);
        self.privkey = bytes;
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        let mut bytes = [0_u8; 32];
        rng.try_fill_bytes(&mut bytes)?;
        self.privkey = bytes;
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        self.pubkey.as_bytes()
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let secret_key = p256::SecretKey::from_bytes(&self.privkey.into()).or(Err(Error::Dh))?;
        let secret_key_scalar = secret_key.to_nonzero_scalar();
        let public_key: p256::elliptic_curve::PublicKey<p256::NistP256> =
            p256::PublicKey::from_sec1_bytes(pubkey).or(Err(Error::Dh))?;
        let dh_output = p256::ecdh::diffie_hellman(secret_key_scalar, public_key.as_affine());
        copy_slices!(dh_output.raw_secret_bytes(), out);
        Ok(())
    }
}

#[cfg(feature = "p521")]
impl P521 {
    fn derive_pubkey(&mut self) {
        use p521::elliptic_curve::point::AffineCoordinates;

        let secret_key = p521::SecretKey::from_bytes(&self.privkey.into()).unwrap();
        let public_key = secret_key.public_key();
        copy_slices!(public_key.as_affine().x(), self.pubkey);
    }

    /// Decode a compact x-coordinate-only public key suitable for ECDH,
    /// as described in the [`noise_update`](https://github.com/noiseprotocol/noise_update)
    /// document and RFC 6090.
    fn decode_pubkey(pubkey: &[u8]) -> Result<p521::PublicKey, Error> {
        if pubkey.len() != P521_LEN {
            return Err(Error::Dh);
        }
        // The `p521` crate has no x-coordinate-only decoding function, so
        // we encode the x-coordinate as a SEC1 compressed point specified
        // with an (arbitrarily) even y-coordinate (SEC1 prefix `0x02`).
        let mut compressed = [0_u8; 1 + P521_LEN];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(pubkey);
        p521::PublicKey::from_sec1_bytes(&compressed).or(Err(Error::Dh))
    }
}

#[cfg(feature = "p521")]
impl Dh for P521 {
    fn name(&self) -> &'static str {
        "P521"
    }

    fn pub_len(&self) -> usize {
        P521_LEN // x-coordinate only
    }

    fn priv_len(&self) -> usize {
        P521_LEN
    }

    fn dh_len(&self) -> usize {
        P521_LEN
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut bytes = [0_u8; P521_LEN];
        copy_slices!(privkey, bytes);
        self.privkey = bytes;
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        // A P-521 scalar is 521 bits, so only the lowest bit of the first byte may be set.
        // Mask the excess bits and reject the (negligibly rare) zero or out-of-range values.
        let mut bytes = [0_u8; P521_LEN];
        loop {
            rng.try_fill_bytes(&mut bytes)?;
            bytes[0] &= 0x01;
            if p521::SecretKey::from_bytes(&bytes.into()).is_ok() {
                break;
            }
        }
        self.privkey = bytes;
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let secret_key = p521::SecretKey::from_bytes(&self.privkey.into()).or(Err(Error::Dh))?;
        let secret_key_scalar = secret_key.to_nonzero_scalar();
        let public_key = Self::decode_pubkey(pubkey)?;
        let dh_output = p521::ecdh::diffie_hellman(secret_key_scalar, public_key.as_affine());
        copy_slices!(dh_output.raw_secret_bytes(), out);
        Ok(())
    }
}

#[cfg(feature = "use-aes-gcm")]
impl Cipher for CipherAesGcm {
    fn name(&self) -> &'static str {
        "AESGCM"
    }

    fn set(&mut self, key: &[u8; CIPHERKEYLEN]) {
        copy_slices!(key, &mut self.key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let aead = Aes256Gcm::new(&self.key.into());

        let mut nonce_bytes = [0_u8; 12];
        copy_slices!(nonce.to_be_bytes(), &mut nonce_bytes[4..]);

        copy_slices!(plaintext, out);

        let tag = aead
            .encrypt_inout_detached(
                &nonce_bytes.into(),
                authtext,
                (&mut out[0..plaintext.len()]).into(),
            )
            .expect("Encryption failed!");

        copy_slices!(tag, &mut out[plaintext.len()..]);

        plaintext.len() + TAGLEN
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let aead = aes_gcm::Aes256Gcm::new(&self.key.into());

        let mut nonce_bytes = [0_u8; 12];
        copy_slices!(nonce.to_be_bytes(), &mut nonce_bytes[4..]);

        let (message, tag) = ciphertext.split_last_chunk::<TAGLEN>().ok_or(Error::Decrypt)?;
        let message_len = message.len();

        copy_slices!(message, out);

        aead.decrypt_inout_detached(
            &nonce_bytes.into(),
            authtext,
            (&mut out[..message_len]).into(),
            tag.into(),
        )
        .map(|()| message_len)
        .map_err(|_| Error::Decrypt)
    }
}

#[cfg(feature = "use-chacha20poly1305")]
impl Cipher for CipherChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; CIPHERKEYLEN]) {
        copy_slices!(key, &mut self.key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0_u8; 12];
        copy_slices!(nonce.to_le_bytes(), &mut nonce_bytes[4..]);

        copy_slices!(plaintext, out);

        let tag = ChaCha20Poly1305::new(&self.key.into())
            .encrypt_inout_detached(
                &nonce_bytes.into(),
                authtext,
                (&mut out[0..plaintext.len()]).into(),
            )
            .unwrap();

        copy_slices!(tag, &mut out[plaintext.len()..]);

        plaintext.len() + tag.len()
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut nonce_bytes = [0_u8; 12];
        copy_slices!(nonce.to_le_bytes(), &mut nonce_bytes[4..]);

        let (message, tag) = ciphertext.split_last_chunk::<TAGLEN>().ok_or(Error::Decrypt)?;
        let message_len = message.len();

        copy_slices!(message, out);

        ChaCha20Poly1305::new(&self.key.into())
            .decrypt_inout_detached(
                &nonce_bytes.into(),
                authtext,
                (&mut out[..message_len]).into(),
                tag.into(),
            )
            .map_err(|_| Error::Decrypt)?;

        Ok(message_len)
    }
}

#[cfg(feature = "use-xchacha20poly1305")]
impl Cipher for CipherXChaChaPoly {
    fn name(&self) -> &'static str {
        "XChaChaPoly"
    }

    fn set(&mut self, key: &[u8; CIPHERKEYLEN]) {
        copy_slices!(key, &mut self.key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0_u8; 24];
        copy_slices!(&nonce.to_le_bytes(), &mut nonce_bytes[16..]);

        copy_slices!(plaintext, out);

        let tag = XChaCha20Poly1305::new(&self.key.into())
            .encrypt_inout_detached(
                &nonce_bytes.into(),
                authtext,
                (&mut out[0..plaintext.len()]).into(),
            )
            .unwrap();

        copy_slices!(tag, &mut out[plaintext.len()..]);

        plaintext.len() + tag.len()
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut nonce_bytes = [0_u8; 24];
        copy_slices!(&nonce.to_le_bytes(), &mut nonce_bytes[16..]);

        let (message, tag) = ciphertext.split_last_chunk::<TAGLEN>().ok_or(Error::Decrypt)?;
        let message_len = message.len();

        copy_slices!(message, out);

        XChaCha20Poly1305::new(&self.key.into())
            .decrypt_inout_detached(
                &nonce_bytes.into(),
                authtext,
                (&mut out[..message_len]).into(),
                tag.into(),
            )
            .map_err(|_| Error::Decrypt)?;

        Ok(message_len)
    }
}

#[cfg(feature = "use-sha2")]
impl Hash for HashSHA256 {
    fn block_len(&self) -> usize {
        64
    }

    fn hash_len(&self) -> usize {
        32
    }

    fn name(&self) -> &'static str {
        "SHA256"
    }

    fn reset(&mut self) {
        self.hasher = Sha256::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize_reset();
        copy_slices!(hash.as_slice(), out);
    }
}

#[cfg(feature = "use-sha2")]
impl Hash for HashSHA512 {
    fn name(&self) -> &'static str {
        "SHA512"
    }

    fn block_len(&self) -> usize {
        128
    }

    fn hash_len(&self) -> usize {
        64
    }

    fn reset(&mut self) {
        self.hasher = Sha512::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize_reset();
        copy_slices!(hash.as_slice(), out);
    }
}

#[cfg(feature = "use-blake2")]
impl Hash for HashBLAKE2b {
    fn name(&self) -> &'static str {
        "BLAKE2b"
    }

    fn block_len(&self) -> usize {
        128
    }

    fn hash_len(&self) -> usize {
        64
    }

    fn reset(&mut self) {
        self.hasher = Blake2b::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize_reset();
        out[..64].copy_from_slice(&hash);
    }
}

#[cfg(feature = "use-blake2")]
impl Hash for HashBLAKE2s {
    fn name(&self) -> &'static str {
        "BLAKE2s"
    }

    fn block_len(&self) -> usize {
        64
    }

    fn hash_len(&self) -> usize {
        32
    }

    fn reset(&mut self) {
        self.hasher = Blake2s::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize_reset();
        out[..32].copy_from_slice(&hash);
    }
}

#[cfg(feature = "use-blake3")]
impl Hash for HashBlake3 {
    fn name(&self) -> &'static str {
        "BLAKE3"
    }

    fn block_len(&self) -> usize {
        blake3::BLOCK_LEN
    }

    fn hash_len(&self) -> usize {
        blake3::OUT_LEN
    }

    fn reset(&mut self) {
        self.hasher = blake3::Hasher::new();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize();
        out[..blake3::OUT_LEN].copy_from_slice(hash.as_bytes());
    }
}

/// Length of the ML-KEM key generation seed, `d || z` in FIPS 203.
#[cfg(feature = "use-mlkem")]
const MLKEM_SEED_LEN: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;
/// Length of an ML-KEM shared secret, and of the encapsulation randomness `m` in FIPS 203.
#[cfg(feature = "use-mlkem")]
const MLKEM_SHARED_SECRET_LEN: usize = libcrux_ml_kem::SHARED_SECRET_SIZE;
/// The ML-KEM modulus, `q` in FIPS 203.
#[cfg(feature = "use-mlkem")]
const MLKEM_MODULUS: u16 = 3329;

/// The modulus check of FIPS 203 section 7.2: every 12-bit coefficient of the encoded
/// polynomial vector must be less than `q`. The trailing 32 bytes of the key are a seed.
///
/// `libcrux` has this check as well. It is repeated here so that what counts as a valid key
/// does not depend on which of that crate's platform-specific implementations is in use.
#[cfg(feature = "use-mlkem")]
fn mlkem_coefficients_are_reduced(pubkey: &[u8]) -> bool {
    let Some(coefficients_len) = pubkey.len().checked_sub(32) else {
        return false;
    };
    let (coefficient_pairs, rest) = pubkey[..coefficients_len].as_chunks::<3>();
    rest.is_empty()
        && coefficient_pairs.iter().all(|&[b0, b1, b2]| {
            let first = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
            let second = u16::from(b1 >> 4) | (u16::from(b2) << 4);
            first < MLKEM_MODULUS && second < MLKEM_MODULUS
        })
}

#[cfg(feature = "use-mlkem")]
macro_rules! mlkem_impl {
    (
        $name:ident, $module:ident, $noise_name:literal,
        $key_pair:ident, $public:ident, $ciphertext:ident
    ) => {
        #[doc = concat!("Wraps `libcrux-ml-kem`'s ", $noise_name, " implementation.")]
        ///
        /// The private key is the 64-byte seed `d || z` of FIPS 203.
        struct $name {
            seed: [u8; MLKEM_SEED_LEN],
            pubkey: [u8; Self::PUB_LEN],
            // `None` until a private key is set.
            key_pair: Option<$module::$key_pair>,
        }

        impl $name {
            const CIPHERTEXT_LEN: usize = core::mem::size_of::<$module::$ciphertext>();
            const PUB_LEN: usize = core::mem::size_of::<$module::$public>();
        }

        impl Default for $name {
            fn default() -> Self {
                Self { seed: [0_u8; MLKEM_SEED_LEN], pubkey: [0_u8; Self::PUB_LEN], key_pair: None }
            }
        }

        impl Kem for $name {
            fn name(&self) -> &'static str {
                $noise_name
            }

            fn pub_len(&self) -> usize {
                Self::PUB_LEN
            }

            fn priv_len(&self) -> usize {
                MLKEM_SEED_LEN
            }

            fn ciphertext_len(&self) -> usize {
                Self::CIPHERTEXT_LEN
            }

            fn shared_secret_len(&self) -> usize {
                MLKEM_SHARED_SECRET_LEN
            }

            fn set(&mut self, privkey: &[u8]) -> Result<(), Error> {
                self.seed = privkey.try_into().map_err(|_| Error::Kem)?;
                let key_pair = $module::generate_key_pair(self.seed);
                self.pubkey = *key_pair.pk();
                self.key_pair = Some(key_pair);
                Ok(())
            }

            fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
                let mut seed = [0_u8; MLKEM_SEED_LEN];
                rng.try_fill_bytes(&mut seed)?;
                self.set(&seed)
            }

            fn pubkey(&self) -> &[u8] {
                &self.pubkey
            }

            fn privkey(&self) -> &[u8] {
                &self.seed
            }

            fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), Error> {
                let key = $module::$public::try_from(pubkey).map_err(|_| Error::Kem)?;
                if mlkem_coefficients_are_reduced(pubkey) && $module::validate_public_key(&key) {
                    Ok(())
                } else {
                    Err(Error::Kem)
                }
            }

            fn encapsulate(
                &self,
                rng: &mut dyn Random,
                pubkey: &[u8],
                shared_secret_out: &mut [u8],
                ciphertext_out: &mut [u8],
            ) -> Result<(), Error> {
                if shared_secret_out.len() != MLKEM_SHARED_SECRET_LEN
                    || ciphertext_out.len() != Self::CIPHERTEXT_LEN
                {
                    return Err(Error::Kem);
                }
                self.validate_pubkey(pubkey)?;
                let key = $module::$public::try_from(pubkey).map_err(|_| Error::Kem)?;
                let mut randomness = [0_u8; MLKEM_SHARED_SECRET_LEN];
                rng.try_fill_bytes(&mut randomness)?;
                let (ciphertext, shared_secret) = $module::encapsulate(&key, randomness);
                shared_secret_out.copy_from_slice(&shared_secret);
                ciphertext_out.copy_from_slice(ciphertext.as_ref());
                Ok(())
            }

            fn decapsulate(
                &self,
                ciphertext: &[u8],
                shared_secret_out: &mut [u8],
            ) -> Result<(), Error> {
                let key_pair = self.key_pair.as_ref().ok_or(Error::Kem)?;
                let ciphertext =
                    $module::$ciphertext::try_from(ciphertext).map_err(|_| Error::Kem)?;
                if shared_secret_out.len() != MLKEM_SHARED_SECRET_LEN {
                    return Err(Error::Kem);
                }
                // ML-KEM decapsulation never fails: a ciphertext that does not decrypt
                // consistently yields a pseudorandom secret, and the handshake then fails at the
                // next AEAD check.
                let shared_secret = $module::decapsulate(key_pair.private_key(), &ciphertext);
                shared_secret_out.copy_from_slice(&shared_secret);
                Ok(())
            }
        }
    };
}

#[cfg(feature = "use-mlkem")]
mlkem_impl!(
    KemMlKem768,
    mlkem768,
    "MLKEM768",
    MlKem768KeyPair,
    MlKem768PublicKey,
    MlKem768Ciphertext
);
#[cfg(feature = "use-mlkem")]
mlkem_impl!(
    KemMlKem1024,
    mlkem1024,
    "MLKEM1024",
    MlKem1024KeyPair,
    MlKem1024PublicKey,
    MlKem1024Ciphertext
);

#[cfg(test)]
#[allow(unused)]
mod tests {
    use super::*;
    use hex::FromHex;

    #[cfg(not(feature = "std"))]
    use alloc::vec::Vec;

    #[test]
    #[cfg(feature = "use-sha2")]
    fn test_sha256() {
        let mut output = [0_u8; 32];
        let mut hasher = HashSHA256::default();
        hasher.input(b"abc");
        hasher.result(&mut output);
        assert_eq!(
            hex::encode(output),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    #[cfg(feature = "use-sha2")]
    fn test_hmac_sha256_sha512() {
        let key = Vec::<u8>::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let data = Vec::<u8>::from_hex(
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        )
        .unwrap();
        let mut output1 = [0_u8; 32];
        let mut hasher = HashSHA256::default();
        hasher.hmac(&key, &data, &mut output1);
        assert_eq!(
            hex::encode(output1),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        let mut output2 = [0_u8; 64];
        let mut hasher = HashSHA512::default();
        hasher.hmac(&key, &data, &mut output2);
        assert_eq!(
            hex::encode(output2),
            "fa73b0089d56a284efb0f0756c890be9\
                                     b1b5dbdd8ee81a3655f83e33b2279d39\
                                     bf3e848279a722c806b485a47e67c807\
                                     b946a337bee8942674278859e13292fb"
        );
    }

    #[test]
    #[cfg(feature = "use-blake2")]
    fn test_blake2b() {
        // BLAKE2b test - draft-saarinen-blake2-06
        let mut output = [0_u8; 64];
        let mut hasher = HashBLAKE2b::default();
        hasher.input(b"abc");
        hasher.result(&mut output);
        assert_eq!(
            hex::encode(output),
            "ba80a53f981c4d0d6a2797b69f12f6e9\
                                    4c212f14685ac4b74b12bb6fdbffa2d1\
                                    7d87c5392aab792dc252d5de4533cc95\
                                    18d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    #[cfg(feature = "use-blake2")]
    fn test_blake2s() {
        // BLAKE2s test - draft-saarinen-blake2-06
        let mut output = [0_u8; 32];
        let mut hasher = HashBLAKE2s::default();
        hasher.input(b"abc");
        hasher.result(&mut output);
        assert_eq!(
            hex::encode(output),
            "508c5e8c327c14e2e1a72ba34eeb452f\
                    37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    #[cfg(feature = "use-blake3")]
    fn test_blake3() {
        let mut output = [0_u8; 32];
        let mut hasher = HashBlake3::default();
        hasher.result(&mut output);
        assert_eq!(
            hex::encode(output),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        hasher.reset();
        hasher.input(b"abc");
        hasher.result(&mut output);
        assert_eq!(
            hex::encode(output),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    #[cfg(feature = "use-curve25519")]
    fn test_curve25519() {
        // Curve25519 test - draft-curves-10
        let mut keypair = Dh25519::default();
        let scalar =
            Vec::<u8>::from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .unwrap();
        keypair.set(&scalar);
        let public =
            Vec::<u8>::from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .unwrap();
        let mut output = [0_u8; 32];
        keypair.dh(&public, &mut output).unwrap();
        assert_eq!(
            hex::encode(output),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    #[cfg(feature = "p256")]
    fn test_p256() {
        // Test vector from RFC 5903, section 8.1
        let mut keypair = P256::default();
        let scalar =
            Vec::<u8>::from_hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433")
                .unwrap();
        keypair.set(&scalar);
        // Public key is prefixed with 0x04, to indicate uncompressed form, as per SEC1 encoding
        let public = Vec::<u8>::from_hex(
            "04\
                D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63\
                56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
        )
        .unwrap();
        let mut output = [0_u8; 32];
        keypair.dh(&public, &mut output).unwrap();
        assert_eq!(
            hex::encode(output),
            "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE".to_lowercase()
        );
    }

    #[cfg(feature = "p521")]
    const P521_KAT_A_PRIV: &str = "\
        011bca59c5206c3b5d2bd95d5ee997be3701676680004f6c22c852d2254c5cc8\
        0383f9aee862c324590cfae68d38611cbb39f8dbde7b1f9655370a396a9c480b\
        28a4";
    #[cfg(feature = "p521")]
    const P521_KAT_A_PUB_X: &str = "\
        01cc8107c956c50cff6ec3fd912da5e9b37a3462a297b3d829d9214b6d57c431\
        04dbc06465c5bb601649c1755ec0bd01e5fd4e02a6e70ce264221df8b610766d\
        20b7";
    #[cfg(feature = "p521")]
    const P521_KAT_B_PRIV: &str = "\
        0195c8a65c0b3ed0f11464c940163ae35ed63ab0981937daed08e317e6f659e8\
        0c6d85e1b52f56dd9e9af91569f255576dc94a2244ee4232c3b8a0312fafa17a\
        b2a2";
    #[cfg(feature = "p521")]
    const P521_KAT_B_PUB_X: &str = "\
        01905cdf0f537672859baf18f0e13136d802bd3ce77e455cebb0a3846f4fe4f2\
        9e982fb8a155e9a03eca9554572c99afe1952b0165ddc12777f297145189ae5c\
        cf85";
    #[cfg(feature = "p521")]
    const P521_KAT_SHARED: &str = "\
        0177fc26eaf49ed60ac2b2500b9be9204964384737f422edda432e8716ef3f9c\
        30d17862e258e96a3abadb40c2d4d659378fccfcf56817eab53c3925e8e27b0c\
        e679";

    #[test]
    #[cfg(feature = "p521")]
    fn test_p521() {
        // Known-answer test generated with OpenSSL (`openssl pkeyutl -derive`), with public
        // keys reduced to their x-coordinate. A's public point has an odd y and B's an even y,
        // so both directions exercise decompression to either sign.
        let mut a = P521::default();
        a.set(&Vec::<u8>::from_hex(P521_KAT_A_PRIV).unwrap());
        assert_eq!(hex::encode(a.pubkey()), P521_KAT_A_PUB_X);

        let mut b = P521::default();
        b.set(&Vec::<u8>::from_hex(P521_KAT_B_PRIV).unwrap());
        assert_eq!(hex::encode(b.pubkey()), P521_KAT_B_PUB_X);

        let mut output = [0_u8; 66];
        a.dh(&Vec::<u8>::from_hex(P521_KAT_B_PUB_X).unwrap(), &mut output).unwrap();
        assert_eq!(hex::encode(output), P521_KAT_SHARED);

        let mut output = [0_u8; 66];
        b.dh(&Vec::<u8>::from_hex(P521_KAT_A_PUB_X).unwrap(), &mut output).unwrap();
        assert_eq!(hex::encode(output), P521_KAT_SHARED);
    }

    #[test]
    #[cfg(feature = "p521")]
    fn test_p521_rejects_invalid_pubkeys() {
        let mut keypair = P521::default();
        keypair.set(&Vec::<u8>::from_hex(P521_KAT_A_PRIV).unwrap());
        let mut output = [0_u8; 66];

        // x equal to the field prime p = 2^521 - 1.
        let mut p = [0xff_u8; 66];
        p[0] = 0x01;
        assert!(keypair.dh(&p, &mut output).is_err(), "accepted x == p");

        // x greater than the field prime.
        let x_too_big = [0xff_u8; 66];
        assert!(keypair.dh(&x_too_big, &mut output).is_err(), "accepted x > p");

        // x = 3 gives y^2 = 27 - 9 + b, which is not a square mod p, so it is not on the curve.
        let mut off_curve = [0_u8; 66];
        off_curve[65] = 3;
        assert!(keypair.dh(&off_curve, &mut output).is_err(), "accepted off-curve x");

        // Wrong lengths, including the 133-byte uncompressed SEC1 encoding.
        let sec1 = [&[0x04_u8][..], &[0_u8; 132][..]].concat();
        for bad in [&[0_u8; 65][..], &[0_u8; 67][..], &sec1[..]] {
            assert!(keypair.dh(bad, &mut output).is_err(), "accepted {}-byte key", bad.len());
        }
    }

    #[test]
    #[cfg(all(feature = "p521", feature = "use-getrandom"))]
    fn test_p521_generate() {
        let mut rng = OsRng;
        for _ in 0..16 {
            let mut a = P521::default();
            let mut b = P521::default();
            a.generate(&mut rng).unwrap();
            b.generate(&mut rng).unwrap();
            assert!(a.privkey()[0] <= 1, "scalar exceeds 521 bits");
            assert_eq!(a.pubkey().len(), a.pub_len());
            let mut out_a = [0_u8; 66];
            let mut out_b = [0_u8; 66];
            a.dh(b.pubkey(), &mut out_a).unwrap();
            b.dh(a.pubkey(), &mut out_b).unwrap();
            assert_eq!(out_a, out_b);
        }
    }

    #[test]
    #[cfg(feature = "use-aes-gcm")]
    fn test_aesgcm() {
        // AES256-GCM tests - gcm-spec.pdf
        // Test Case 13
        let key = [0_u8; 32];
        let nonce = 0_u64;
        let plaintext = [0_u8; 0];
        let authtext = [0_u8; 0];
        let mut ciphertext = [0_u8; 16];
        let mut cipher1 = CipherAesGcm::default();
        cipher1.set(&key);
        cipher1.encrypt(nonce, &authtext, &plaintext, &mut ciphertext);
        assert_eq!(hex::encode(ciphertext), "530f8afbc74536b9a963b4f1c4cb738b");

        let mut resulttext = [0_u8; 1];
        let mut cipher2 = CipherAesGcm::default();
        cipher2.set(&key);
        cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).unwrap();
        assert_eq!(resulttext[0], 0);
        ciphertext[0] ^= 1;
        assert!(cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).is_err());

        // Test Case 14
        let plaintext2 = [0_u8; 16];
        let mut ciphertext2 = [0_u8; 32];
        let mut cipher3 = CipherAesGcm::default();
        cipher3.set(&key);
        cipher3.encrypt(nonce, &authtext, &plaintext2, &mut ciphertext2);
        assert_eq!(
            hex::encode(ciphertext2),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );

        let mut resulttext2 = [1_u8; 16];
        let mut cipher4 = CipherAesGcm::default();
        cipher4.set(&key);
        cipher4.decrypt(nonce, &authtext, &ciphertext2, &mut resulttext2).unwrap();
        assert_eq!(plaintext2, resulttext2);
        ciphertext2[0] ^= 1;
        assert!(cipher4.decrypt(nonce, &authtext, &ciphertext2, &mut resulttext2).is_err());
    }

    #[test]
    #[cfg(feature = "use-chacha20poly1305")]
    fn test_chachapoly_empty() {
        //ChaChaPoly round-trip test, empty plaintext
        let key = [0_u8; 32];
        let nonce = 0_u64;
        let plaintext = [0_u8; 0];
        let authtext = [0_u8; 0];
        let mut ciphertext = [0_u8; 16];
        let mut cipher1 = CipherChaChaPoly::default();
        cipher1.set(&key);
        cipher1.encrypt(nonce, &authtext, &plaintext, &mut ciphertext);

        let mut resulttext = [0_u8; 1];
        let mut cipher2 = CipherChaChaPoly::default();
        cipher2.set(&key);
        cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).unwrap();
        assert_eq!(resulttext[0], 0);
        ciphertext[0] ^= 1;
        assert!(cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).is_err());
    }

    #[test]
    #[cfg(feature = "use-chacha20poly1305")]
    fn test_chachapoly_nonempty() {
        //ChaChaPoly round-trip test, non-empty plaintext
        let key = [0_u8; 32];
        let nonce = 0_u64;
        let plaintext = [0x34_u8; 117];
        let authtext = [0_u8; 0];
        let mut ciphertext = [0_u8; 133];
        let mut cipher1 = CipherChaChaPoly::default();
        cipher1.set(&key);
        cipher1.encrypt(nonce, &authtext, &plaintext, &mut ciphertext);

        let mut resulttext = [0_u8; 117];
        let mut cipher2 = CipherChaChaPoly::default();
        cipher2.set(&key);
        cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).unwrap();
        assert_eq!(hex::encode(resulttext), hex::encode(plaintext));
    }

    #[test]
    #[cfg(feature = "use-xchacha20poly1305")]
    fn test_xchachapoly_nonempty() {
        //XChaChaPoly round-trip test, non-empty plaintext
        let key = [0_u8; 32];
        let nonce = 0_u64;
        let plaintext = [0x34_u8; 117];
        let authtext = [0_u8; 0];
        let mut ciphertext = [0_u8; 133];
        let mut cipher1 = CipherXChaChaPoly::default();
        cipher1.set(&key);
        cipher1.encrypt(nonce, &authtext, &plaintext, &mut ciphertext);

        let mut resulttext = [0_u8; 117];
        let mut cipher2 = CipherXChaChaPoly::default();
        cipher2.set(&key);
        cipher2.decrypt(nonce, &authtext, &ciphertext, &mut resulttext).unwrap();
        assert_eq!(hex::encode(resulttext), hex::encode(plaintext));
    }

    #[test]
    #[cfg(feature = "use-chacha20poly1305")]
    fn test_chachapoly_known_answer() {
        //ChaChaPoly known-answer test - RFC 7539
        let key = <[u8; 32]>::from_hex(
            "1c9240a5eb55d38af333888604f6b5f0\
                  473917c1402b80099dca5cbc207075c0",
        )
        .unwrap();
        let nonce = 0x0807_0605_0403_0201_u64;
        let ciphertext = Vec::<u8>::from_hex(
            "64a0861575861af460f062c79be643bd\
                         5e805cfd345cf389f108670ac76c8cb2\
                         4c6cfc18755d43eea09ee94e382d26b0\
                         bdb7b73c321b0100d4f03b7f355894cf\
                         332f830e710b97ce98c8a84abd0b9481\
                         14ad176e008d33bd60f982b1ff37c855\
                         9797a06ef4f0ef61c186324e2b350638\
                         3606907b6a7c02b0f9f6157b53c867e4\
                         b9166c767b804d46a59b5216cde7a4e9\
                         9040c5a40433225ee282a1b0a06c523e\
                         af4534d7f83fa1155b0047718cbc546a\
                         0d072b04b3564eea1b422273f548271a\
                         0bb2316053fa76991955ebd63159434e\
                         cebb4e466dae5a1073a6727627097a10\
                         49e617d91d361094fa68f0ff77987130\
                         305beaba2eda04df997b714d6c6f2c29\
                         a6ad5cb4022b02709b",
        )
        .unwrap();
        let tag = Vec::<u8>::from_hex("eead9d67890cbb22392336fea1851f38").unwrap();
        let authtext = Vec::<u8>::from_hex("f33388860000000000004e91").unwrap();
        let mut combined_text = [0_u8; 1024];
        let mut out = [0_u8; 1024];
        copy_slices!(&ciphertext, &mut combined_text);
        copy_slices!(&tag[0..TAGLEN], &mut combined_text[ciphertext.len()..]);

        let mut cipher = CipherChaChaPoly::default();
        cipher.set(&key);
        cipher
            .decrypt(
                nonce,
                &authtext,
                &combined_text[..ciphertext.len() + TAGLEN],
                &mut out[..ciphertext.len()],
            )
            .unwrap();
        let desired_plaintext = "496e7465726e65742d44726166747320\
                                 61726520647261667420646f63756d65\
                                 6e74732076616c696420666f72206120\
                                 6d6178696d756d206f6620736978206d\
                                 6f6e74687320616e64206d6179206265\
                                 20757064617465642c207265706c6163\
                                 65642c206f72206f62736f6c65746564\
                                 206279206f7468657220646f63756d65\
                                 6e747320617420616e792074696d652e\
                                 20497420697320696e617070726f7072\
                                 6961746520746f2075736520496e7465\
                                 726e65742d4472616674732061732072\
                                 65666572656e6365206d617465726961\
                                 6c206f7220746f206369746520746865\
                                 6d206f74686572207468616e20617320\
                                 2fe2809c776f726b20696e2070726f67\
                                 726573732e2fe2809d";
        assert_eq!(hex::encode(&out[..ciphertext.len()]), desired_plaintext);
    }

    #[test]
    fn test_rng_resolver() {
        let rng = DefaultResolver.resolve_rng();

        if cfg!(feature = "use-getrandom") {
            assert!(rng.is_some());
        } else {
            assert!(rng.is_none());
        }
    }
}
