//! The traits for cryptographic implementations that can be used by Noise.

use crate::{
    Error,
    constants::{CIPHERKEYLEN, MAXBLOCKLEN, MAXHASHLEN, TAGLEN},
};

/// CSPRNG operations
pub trait Random: Send + Sync {
    /// Fill `dest` entirely with random data.
    ///
    /// # Errors
    /// Returns `Error::Rng` in the event that the provided RNG failed.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

/// Diffie-Hellman operations
pub trait Dh: Send + Sync {
    /// The string that the Noise spec defines for the primitive
    fn name(&self) -> &'static str;

    /// The length in bytes of a public key for this primitive
    fn pub_len(&self) -> usize;

    /// The length in bytes of a private key for this primitive
    fn priv_len(&self) -> usize;

    /// Set the private key
    fn set(&mut self, privkey: &[u8]);

    /// Generate a new private key
    ///
    /// # Errors
    /// Returns `Error::Rng` in the event that the provided RNG failed.
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error>;

    /// Get the public key
    fn pubkey(&self) -> &[u8];

    /// Get the private key
    fn privkey(&self) -> &[u8];

    /// Calculate a Diffie-Hellman exchange.
    ///
    /// `pubkey` is `pub_len()` bytes long and `out` is `dh_len()` bytes long.
    ///
    /// # Errors
    /// Returns `Error::Dh` in the event that the Diffie-Hellman failed.
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error>;

    /// The lenght in bytes of of the DH key exchange. Defaults to the public key.
    fn dh_len(&self) -> usize {
        self.pub_len()
    }
}

/// Key encapsulation operations, for the "mlkem" pattern modifier.
///
/// One object holds one key pair. Encapsulating to someone else's public key needs no key pair,
/// so it works on an object that has none.
#[cfg(feature = "mlkem")]
pub trait Kem: Send + Sync {
    /// The string that the Noise spec defines for the primitive
    fn name(&self) -> &'static str;

    /// The length in bytes of a public key for this primitive
    fn pub_len(&self) -> usize;

    /// The length in bytes of a private key for this primitive. For ML-KEM this is the 64-byte
    /// seed `d || z` that the key pair is derived from.
    fn priv_len(&self) -> usize;

    /// The length in bytes of a KEM ciphertext: the output of `encapsulate`, which carries a
    /// shared secret to the holder of the private key. It is fixed for each primitive, as a KEM
    /// encrypts no message of the caller's.
    fn ciphertext_len(&self) -> usize;

    /// The length in bytes of a shared secret for this primitive
    fn shared_secret_len(&self) -> usize;

    /// Set the private key, deriving the public key from it.
    ///
    /// # Errors
    /// Returns `Error::Kem` if `privkey` is not a private key for this primitive.
    fn set(&mut self, privkey: &[u8]) -> Result<(), Error>;

    /// Generate a new key pair
    ///
    /// # Errors
    /// Returns `Error::Rng` in the event that the provided RNG failed.
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error>;

    /// Get the public key
    fn pubkey(&self) -> &[u8];

    /// Get the private key
    fn privkey(&self) -> &[u8];

    /// Check a public key received from a peer, as the primitive requires before encapsulating
    /// to it (for ML-KEM, the checks of FIPS 203 section 7.2).
    ///
    /// # Errors
    /// Returns `Error::Kem` if the key is invalid.
    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), Error>;

    /// Encapsulate a fresh shared secret to `pubkey`, writing `shared_secret_len()` bytes to
    /// `shared_secret_out` and `ciphertext_len()` bytes to `ciphertext_out`.
    ///
    /// # Errors
    /// Returns `Error::Kem` if the public key is invalid, or `Error::Rng` if the RNG failed.
    fn encapsulate(
        &self,
        rng: &mut dyn Random,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(), Error>;

    /// Decapsulate `ciphertext` with this object's private key, writing `shared_secret_len()`
    /// bytes to `shared_secret_out`.
    ///
    /// # Errors
    /// Returns `Error::Kem` if no private key is set or the ciphertext is malformed.
    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<(), Error>;
}

/// Cipher operations
pub trait Cipher: Send + Sync {
    /// The string that the Noise spec defines for the primitive
    fn name(&self) -> &'static str;

    /// Set the key
    fn set(&mut self, key: &[u8; CIPHERKEYLEN]);

    /// Encrypt (with associated data) a given plaintext.
    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize;

    /// Decrypt (with associated data) a given ciphertext.
    ///
    /// # Errors
    /// Returns `Error::Decrypt` in the event that the decryption failed.
    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error>;

    /// Rekey according to Section 4.2 of the Noise Specification, with a default
    /// implementation guaranteed to be secure for all ciphers.
    fn rekey(&mut self) {
        let mut ciphertext = [0; CIPHERKEYLEN + TAGLEN];
        let ciphertext_len = self.encrypt(u64::MAX, &[], &[0; CIPHERKEYLEN], &mut ciphertext);
        assert_eq!(ciphertext_len, ciphertext.len(), "unexpected ciphertext length for rekey");

        // TODO(mcginty): use `split_array_ref` once stable to avoid memory inefficiency
        let mut key = [0_u8; CIPHERKEYLEN];
        key.copy_from_slice(&ciphertext[..CIPHERKEYLEN]);

        self.set(&key);
    }
}

/// Hashing operations
pub trait Hash: Send + Sync {
    /// The string that the Noise spec defines for the primitive
    fn name(&self) -> &'static str;

    /// The block length for the primitive
    fn block_len(&self) -> usize;

    /// The final hash digest length for the primitive
    fn hash_len(&self) -> usize;

    /// Reset the internal state
    fn reset(&mut self);

    /// Provide input to the internal state
    fn input(&mut self, data: &[u8]);

    /// Get the resulting hash
    fn result(&mut self, out: &mut [u8]);

    /// Calculate HMAC, as specified in the Noise spec.
    ///
    /// NOTE: This method clobbers the existing internal state
    fn hmac(&mut self, key: &[u8], data: &[u8], out: &mut [u8]) {
        assert!(key.len() <= self.block_len(), "unexpectedly large key length for hmac");
        let block_len = self.block_len();
        let hash_len = self.hash_len();
        let mut ipad = [0x36_u8; MAXBLOCKLEN];
        let mut opad = [0x5c_u8; MAXBLOCKLEN];
        for count in 0..key.len() {
            ipad[count] ^= key[count];
            opad[count] ^= key[count];
        }
        self.reset();
        self.input(&ipad[..block_len]);
        self.input(data);
        let mut inner_output = [0_u8; MAXHASHLEN];
        self.result(&mut inner_output);
        self.reset();
        self.input(&opad[..block_len]);
        self.input(&inner_output[..hash_len]);
        self.result(out);
    }

    /// Derive keys as specified in the Noise spec.
    ///
    /// NOTE: This method clobbers the existing internal state
    fn hkdf(
        &mut self,
        chaining_key: &[u8],
        input_key_material: &[u8],
        outputs: usize,
        out1: &mut [u8],
        out2: &mut [u8],
        out3: &mut [u8],
    ) {
        let hash_len = self.hash_len();
        let mut temp_key = [0_u8; MAXHASHLEN];
        self.hmac(chaining_key, input_key_material, &mut temp_key);
        self.hmac(&temp_key, &[1_u8], out1);
        if outputs == 1 {
            return;
        }

        let mut in2 = [0_u8; MAXHASHLEN + 1];
        copy_slices!(out1[0..hash_len], &mut in2);
        in2[hash_len] = 2;
        self.hmac(&temp_key, &in2[..=hash_len], out2);
        if outputs == 2 {
            return;
        }

        let mut in3 = [0_u8; MAXHASHLEN + 1];
        copy_slices!(out2[0..hash_len], &mut in3);
        in3[hash_len] = 3;
        self.hmac(&temp_key, &in3[..=hash_len], out3);
    }
}

/// A tiny trait to contain the handshake checkpointing to restore good state
/// upon failure/tainted inputs. This is only ever used during the handshake
/// phase.
pub(crate) trait Checkpoint<C> {
    fn checkpoint(&self) -> C;
    fn restore(&mut self, checkpoint: C);
}
