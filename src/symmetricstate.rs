#[cfg(not(feature = "std"))]
use alloc::boxed::Box;

use crate::{
    cipherstate::CipherState,
    constants::{CIPHERKEYLEN, MAXHASHLEN},
    error::Error,
    types::{Checkpoint, Hash},
    utils::{Zeroizing, wipe},
};

// Not `Copy`: it holds key material and wipes itself on drop.
#[derive(Clone)]
pub(crate) struct SymmetricStateData {
    h: [u8; MAXHASHLEN],
    ck: [u8; MAXHASHLEN],
    has_key: bool,
    // TODO(mcginty): not ideal to store an extra copy of the key, but necessary for checkpointing.
    // Re-evaluate upon a larger API re-work.
    cipher_key: [u8; CIPHERKEYLEN],
}

impl SymmetricStateData {
    /// Overwrite all key material with zeroes. Called on drop.
    fn wipe_secrets(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.ck);
        wipe(&mut self.cipher_key);
    }
}

impl Drop for SymmetricStateData {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

pub(crate) struct SymmetricStateCheckpoint {
    inner: SymmetricStateData,
    cipher_n: u64,
}

impl Default for SymmetricStateData {
    fn default() -> Self {
        SymmetricStateData {
            h: [0_u8; MAXHASHLEN],
            ck: [0_u8; MAXHASHLEN],
            has_key: false,
            cipher_key: [0_u8; CIPHERKEYLEN],
        }
    }
}

pub(crate) struct SymmetricState {
    cipherstate: CipherState,
    hasher: Box<dyn Hash>,
    inner: SymmetricStateData,
}

impl SymmetricState {
    pub fn new(cipherstate: CipherState, hasher: Box<dyn Hash>) -> SymmetricState {
        SymmetricState { cipherstate, hasher, inner: SymmetricStateData::default() }
    }

    pub fn initialize(&mut self, handshake_name: &str) {
        if handshake_name.len() <= self.hasher.hash_len() {
            copy_slices!(handshake_name.as_bytes(), self.inner.h);
        } else {
            self.hasher.reset();
            self.hasher.input(handshake_name.as_bytes());
            self.hasher.result(&mut self.inner.h);
        }
        copy_slices!(self.inner.h, &mut self.inner.ck);
        self.inner.has_key = false;
    }

    pub fn mix_key(&mut self, data: &[u8]) {
        let hash_len = self.hasher.hash_len();
        let mut ck = Zeroizing::new([0_u8; MAXHASHLEN]);
        let mut temp_k = Zeroizing::new([0_u8; MAXHASHLEN]);
        self.hasher.hkdf(
            &self.inner.ck[..hash_len],
            data,
            2,
            &mut ck[..],
            &mut temp_k[..],
            &mut [],
        );

        // Write straight into the long-lived state, so there's no extra copy of the key to wipe.
        self.inner.ck.copy_from_slice(&ck[..]);
        self.inner.cipher_key.copy_from_slice(&temp_k[..CIPHERKEYLEN]);
        self.cipherstate.set(&self.inner.cipher_key, 0);
        self.inner.has_key = true;
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        let hash_len = self.hasher.hash_len();
        self.hasher.reset();
        self.hasher.input(&self.inner.h[..hash_len]);
        self.hasher.input(data);
        self.hasher.result(&mut self.inner.h);
    }

    pub fn mix_key_and_hash(&mut self, data: &[u8]) {
        let hash_len = self.hasher.hash_len();
        let mut ck = Zeroizing::new([0_u8; MAXHASHLEN]);
        let mut temp_h = Zeroizing::new([0_u8; MAXHASHLEN]);
        let mut temp_k = Zeroizing::new([0_u8; MAXHASHLEN]);
        self.hasher.hkdf(
            &self.inner.ck[..hash_len],
            data,
            3,
            &mut ck[..],
            &mut temp_h[..],
            &mut temp_k[..],
        );
        self.inner.ck.copy_from_slice(&ck[..]);
        self.mix_hash(&temp_h[..hash_len]);

        self.inner.cipher_key.copy_from_slice(&temp_k[..CIPHERKEYLEN]);
        self.cipherstate.set(&self.inner.cipher_key, 0);
        self.inner.has_key = true;
    }

    pub fn has_key(&self) -> bool {
        self.inner.has_key
    }

    /// Encrypt a message and mixes in the hash of the output
    pub fn encrypt_and_mix_hash(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let hash_len = self.hasher.hash_len();
        let output_len = if self.inner.has_key {
            self.cipherstate.encrypt_ad(&self.inner.h[..hash_len], plaintext, out)?
        } else {
            if out.len() < plaintext.len() {
                return Err(Error::Input);
            }
            copy_slices!(plaintext, out);
            plaintext.len()
        };
        self.mix_hash(&out[..output_len]);
        Ok(output_len)
    }

    pub fn decrypt_and_mix_hash(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let hash_len = self.hasher.hash_len();
        let payload_len = if self.inner.has_key {
            self.cipherstate.decrypt_ad(&self.inner.h[..hash_len], data, out)?
        } else {
            if out.len() < data.len() {
                return Err(Error::Decrypt);
            }
            copy_slices!(data, out);
            data.len()
        };
        self.mix_hash(data);
        Ok(payload_len)
    }

    pub fn split(&mut self, child1: &mut CipherState, child2: &mut CipherState) {
        let mut temp_k1 = Zeroizing::new([0_u8; MAXHASHLEN]);
        let mut temp_k2 = Zeroizing::new([0_u8; MAXHASHLEN]);
        self.split_raw(&mut temp_k1[..], &mut temp_k2[..]);

        let mut cipher_key = Zeroizing::new([0_u8; CIPHERKEYLEN]);
        cipher_key.copy_from_slice(&temp_k1[..CIPHERKEYLEN]);
        child1.set(&cipher_key, 0);
        cipher_key.copy_from_slice(&temp_k2[..CIPHERKEYLEN]);
        child2.set(&cipher_key, 0);
    }

    pub fn split_raw(&mut self, out1: &mut [u8], out2: &mut [u8]) {
        let hash_len = self.hasher.hash_len();
        self.hasher.hkdf(&self.inner.ck[..hash_len], &[0_u8; 0], 2, out1, out2, &mut []);
    }

    pub fn handshake_hash(&self) -> &[u8] {
        let hash_len = self.hasher.hash_len();
        &self.inner.h[..hash_len]
    }
}

impl Checkpoint<SymmetricStateCheckpoint> for SymmetricState {
    fn checkpoint(&self) -> SymmetricStateCheckpoint {
        SymmetricStateCheckpoint { inner: self.inner.clone(), cipher_n: self.cipherstate.nonce() }
    }

    fn restore(&mut self, checkpoint: SymmetricStateCheckpoint) {
        // The old `self.inner` is dropped (and wiped) by this assignment.
        self.inner = checkpoint.inner;
        if self.inner.has_key {
            self.cipherstate.set(&self.inner.cipher_key, checkpoint.cipher_n);
        }
    }
}

#[cfg(all(test, feature = "zeroize"))]
mod tests {
    use super::*;

    #[test]
    fn wipe_secrets_clears_every_secret_field() {
        let mut data = SymmetricStateData {
            h: [0xA1; MAXHASHLEN],
            ck: [0xB2; MAXHASHLEN],
            has_key: true,
            cipher_key: [0xC3; CIPHERKEYLEN],
        };
        data.wipe_secrets();
        assert_eq!(data.h, [0; MAXHASHLEN]);
        assert_eq!(data.ck, [0; MAXHASHLEN]);
        assert_eq!(data.cipher_key, [0; CIPHERKEYLEN]);
    }
}
