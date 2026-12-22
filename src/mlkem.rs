//! Handshake processing for the "mlkem" pattern modifier, following
//! [NoiseMLKEM](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md).
//!
//! Tokens are processed as:
//!
//! * `e`: public key in clear, `MixHash(public key)`
//! * `s`: `EncryptAndHash(public key)`
//! * `ekem`: ciphertext in clear, `MixHash(ciphertext)`, `MixKey(shared secret)`
//! * `skem`: `EncryptAndHash(ciphertext)`, `MixKey(shared secret)`
//! * `r`: 16 random bytes in clear, `MixHash(r)`, `MixKey(r)`
//! * `psk`: `MixKeyAndHash(psk)`

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec, vec::Vec};
use core::convert::TryFrom;

use subtle::ConstantTimeEq;

use crate::{
    cipherstate::{CipherState, CipherStates},
    constants::{
        MAXKEMCTLEN, MAXKEMPUBLEN, MAXKEMSSLEN, MAXMSGLEN, MAXPUBLEN, NONCELEN, PSKLEN, TAGLEN,
    },
    error::{Error, InitStage, StateProblem},
    handshakestate::HandshakeState,
    params::{HandshakeTokens, NoiseParams, Token},
    symmetricstate::SymmetricState,
    types::{Dh, Hash, Kem, Random},
    utils::Toggle,
};

/// A key pair for an "mlkem" handshake: a KEM alone, or a hybrid of a KEM and a DH function that
/// is treated as one KEM.
///
/// Every value of a hybrid is the KEM part followed by the DH part:
///
/// * public key: KEM public key, DH public key
/// * private key: KEM private key, DH private key
/// * ciphertext: KEM ciphertext, public key of a DH key pair made for this ciphertext alone
/// * shared secret: KEM shared secret, DH output of that fresh key and the recipient's DH key
pub(crate) struct KemKey {
    kem: Box<dyn Kem>,
    dh: Option<Box<dyn Dh>>,
    pubkey: Vec<u8>,
}

impl KemKey {
    pub(crate) fn new(kem: Box<dyn Kem>, dh: Option<Box<dyn Dh>>) -> Self {
        let mut key = Self { kem, dh, pubkey: Vec::new() };
        key.pubkey = vec![0_u8; key.pub_len()];
        key
    }

    fn dh_pub_len(&self) -> usize {
        self.dh.as_ref().map_or(0, |dh| dh.pub_len())
    }

    pub(crate) fn pub_len(&self) -> usize {
        self.kem.pub_len() + self.dh_pub_len()
    }

    pub(crate) fn priv_len(&self) -> usize {
        self.kem.priv_len() + self.dh.as_ref().map_or(0, |dh| dh.priv_len())
    }

    pub(crate) fn ciphertext_len(&self) -> usize {
        self.kem.ciphertext_len() + self.dh_pub_len()
    }

    pub(crate) fn shared_secret_len(&self) -> usize {
        self.kem.shared_secret_len() + self.dh.as_ref().map_or(0, |dh| dh.dh_len())
    }

    fn store_pubkey(&mut self) {
        let (kem_pubkey, dh_pubkey) = self.pubkey.split_at_mut(self.kem.pub_len());
        kem_pubkey.copy_from_slice(self.kem.pubkey());
        if let Some(dh) = &self.dh {
            dh_pubkey.copy_from_slice(dh.pubkey());
        }
    }

    /// Set the private key, deriving the public key from it.
    pub(crate) fn set(&mut self, privkey: &[u8]) -> Result<(), Error> {
        if privkey.len() != self.priv_len() {
            return Err(Error::Kem);
        }
        let (kem_privkey, dh_privkey) = privkey.split_at(self.kem.priv_len());
        self.kem.set(kem_privkey)?;
        if let Some(dh) = &mut self.dh {
            dh.set(dh_privkey);
        }
        self.store_pubkey();
        Ok(())
    }

    /// Generate a new key pair.
    pub(crate) fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        self.kem.generate(rng)?;
        if let Some(dh) = &mut self.dh {
            dh.generate(rng)?;
        }
        self.store_pubkey();
        Ok(())
    }

    pub(crate) fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    pub(crate) fn privkey(&self) -> Vec<u8> {
        let mut privkey = self.kem.privkey().to_vec();
        if let Some(dh) = &self.dh {
            privkey.extend_from_slice(dh.privkey());
        }
        privkey
    }

    /// Check a public key received from a peer.
    ///
    /// Only the KEM half is checked here, because a [`Dh`] has no way to check a public key
    /// without using it. A bad DH half fails the encapsulation instead: see `check_dh_output`.
    pub(crate) fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), Error> {
        if pubkey.len() != self.pub_len() {
            return Err(Error::Kem);
        }
        self.kem.validate_pubkey(&pubkey[..self.kem.pub_len()])
    }

    /// A peer can force the DH half of a hybrid secret to all zeros with a low-order public
    /// key. The KEM half still randomizes the secret, but the draft says that invalid public
    /// keys must abort the handshake, and both sides have to agree on whether to go on.
    fn check_dh_output(output: &[u8]) -> Result<(), Error> {
        let mut nonzero = 0_u8;
        for byte in output {
            nonzero |= byte;
        }
        if bool::from(nonzero.ct_eq(&0)) { Err(Error::Dh) } else { Ok(()) }
    }

    /// Encapsulate a fresh secret to `pubkey`. This replaces the DH half of this object's own
    /// key pair with the one made for the ciphertext, so it must not be an object whose key
    /// pair is still needed.
    pub(crate) fn encapsulate(
        &mut self,
        rng: &mut dyn Random,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(), Error> {
        if pubkey.len() != self.pub_len()
            || shared_secret_out.len() != self.shared_secret_len()
            || ciphertext_out.len() != self.ciphertext_len()
        {
            return Err(Error::Kem);
        }
        let (kem_pubkey, dh_pubkey) = pubkey.split_at(self.kem.pub_len());
        let (kem_secret, dh_secret) = shared_secret_out.split_at_mut(self.kem.shared_secret_len());
        let (kem_ciphertext, dh_ciphertext) =
            ciphertext_out.split_at_mut(self.kem.ciphertext_len());

        self.kem.encapsulate(rng, kem_pubkey, kem_secret, kem_ciphertext)?;
        if let Some(dh) = &mut self.dh {
            dh.generate(rng)?;
            dh_ciphertext.copy_from_slice(dh.pubkey());
            dh.dh(dh_pubkey, dh_secret)?;
            Self::check_dh_output(dh_secret)?;
        }
        Ok(())
    }

    /// Decapsulate `ciphertext` with this key pair's private key.
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), Error> {
        if ciphertext.len() != self.ciphertext_len()
            || shared_secret_out.len() != self.shared_secret_len()
        {
            return Err(Error::Kem);
        }
        let (kem_ciphertext, dh_ciphertext) = ciphertext.split_at(self.kem.ciphertext_len());
        let (kem_secret, dh_secret) = shared_secret_out.split_at_mut(self.kem.shared_secret_len());

        self.kem.decapsulate(kem_ciphertext, kem_secret)?;
        if let Some(dh) = &self.dh {
            dh.dh(dh_ciphertext, dh_secret)?;
            Self::check_dh_output(dh_secret)?;
        }
        Ok(())
    }
}

/// The local keys of a handshake that uses the "mlkem" modifier. Remote public keys live in the
/// `rs` and `re` fields of [`HandshakeState`], as DH public keys do.
pub(crate) struct MlkemKeys {
    /// The local static key pair, on if this party has one.
    s: Toggle<KemKey>,
    /// The local ephemeral key pair, on once its public key has been sent.
    e: Toggle<KemKey>,
    /// Performs every encapsulation, and holds no key pair of its own.
    encapsulator: KemKey,
}

impl MlkemKeys {
    pub(crate) fn new(s: Toggle<KemKey>, e: KemKey, encapsulator: KemKey) -> Result<Self, Error> {
        // The handshake code uses fixed-size buffers, so bound what a custom resolver returns.
        if e.pub_len() > MAXKEMPUBLEN
            || e.ciphertext_len() > MAXKEMCTLEN
            || e.shared_secret_len() > MAXKEMSSLEN
        {
            return Err(InitStage::ValidateKeyLengths.into());
        }
        Ok(Self { s, e: Toggle::off(e), encapsulator })
    }

    pub(crate) fn pub_len(&self) -> usize {
        self.e.pub_len()
    }
}

/// Stands in for the DH objects of [`HandshakeState`], which an "mlkem" handshake never uses.
struct NoDh;

impl Dh for NoDh {
    fn name(&self) -> &'static str {
        ""
    }

    fn pub_len(&self) -> usize {
        0
    }

    fn priv_len(&self) -> usize {
        0
    }

    fn set(&mut self, _privkey: &[u8]) {}

    fn generate(&mut self, _rng: &mut dyn Random) -> Result<(), Error> {
        Err(Error::Dh)
    }

    fn pubkey(&self) -> &[u8] {
        &[]
    }

    fn privkey(&self) -> &[u8] {
        &[]
    }

    fn dh(&self, _pubkey: &[u8], _out: &mut [u8]) -> Result<(), Error> {
        Err(Error::Dh)
    }
}

impl HandshakeState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_mlkem(
        rng: Box<dyn Random>,
        cipherstate: CipherState,
        hasher: Box<dyn Hash>,
        keys: MlkemKeys,
        fixed_ephemeral: bool,
        remote_static: Option<&[u8]>,
        initiator: bool,
        params: NoiseParams,
        psks: &[Option<[u8; PSKLEN]>; 10],
        prologue: &[u8],
        cipherstates: CipherStates,
    ) -> Result<HandshakeState, Error> {
        let tokens = HandshakeTokens::try_from(&params.handshake)?;
        let pub_len = keys.pub_len();

        let mut rs = Toggle::off([0_u8; MAXPUBLEN]);
        if let Some(key) = remote_static {
            keys.e.validate_pubkey(key)?;
            rs[..pub_len].copy_from_slice(key);
            rs.enable();
        }

        let mut symmetricstate = SymmetricState::new(cipherstate, hasher);
        symmetricstate.initialize(&params.name);
        symmetricstate.mix_hash(prologue);

        // Pre-messages, the initiator's first as in Noise. Each `s` is one `MixHash` of the whole
        // public key, which for a hybrid is the KEM part followed by the DH part.
        for (premsg, key_is_initiators) in
            [(tokens.premsg_pattern_i, true), (tokens.premsg_pattern_r, false)]
        {
            for token in premsg {
                if *token != Token::S {
                    return Err(StateProblem::MissingKeyMaterial.into());
                }
                if key_is_initiators == initiator {
                    let s = keys.s.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    symmetricstate.mix_hash(s.pubkey());
                } else {
                    let key = rs.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    symmetricstate.mix_hash(&key[..pub_len]);
                }
            }
        }

        Ok(HandshakeState {
            rng,
            symmetricstate,
            cipherstates,
            s: Toggle::off(Box::new(NoDh)),
            e: Toggle::off(Box::new(NoDh)),
            fixed_ephemeral,
            rs,
            re: Toggle::off([0_u8; MAXPUBLEN]),
            initiator,
            params,
            psks: *psks,
            mlkem: Some(keys),
            my_turn: initiator,
            message_patterns: tokens.msg_patterns,
            pattern_position: 0,
        })
    }

    /// `_write_message` for a handshake that uses the "mlkem" modifier. The caller has already
    /// checked that it is this party's turn and that the handshake is not finished.
    pub(crate) fn _write_message_mlkem(
        &mut self,
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, Error> {
        let mlkem = self.mlkem.as_mut().ok_or(StateProblem::MissingKeyMaterial)?;
        let pub_len = mlkem.pub_len();
        let ciphertext_len = mlkem.e.ciphertext_len();
        let secret_len = mlkem.e.shared_secret_len();

        let mut byte_index = 0;
        for token in &self.message_patterns[self.pattern_position] {
            match *token {
                Token::E => {
                    if byte_index + pub_len > message.len() {
                        return Err(Error::Input);
                    }
                    if !self.fixed_ephemeral {
                        mlkem.e.generate(&mut *self.rng)?;
                    }
                    let pubkey = mlkem.e.pubkey();
                    message[byte_index..byte_index + pub_len].copy_from_slice(pubkey);
                    byte_index += pub_len;
                    // Unlike Noise section 9.2 there is no `MixKey(e)` in a PSK handshake: the
                    // `r` token randomizes a PSK-derived key instead.
                    self.symmetricstate.mix_hash(pubkey);
                    mlkem.e.enable();
                },
                Token::S => {
                    let s = mlkem.s.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if byte_index + pub_len + tag_len > message.len() {
                        return Err(Error::Input);
                    }
                    byte_index += self
                        .symmetricstate
                        .encrypt_and_mix_hash(s.pubkey(), &mut message[byte_index..])?;
                },
                Token::Psk(n) => match self.psks[usize::from(n)] {
                    Some(psk) => self.symmetricstate.mix_key_and_hash(&psk),
                    None => return Err(StateProblem::MissingPsk.into()),
                },
                Token::R => {
                    if byte_index + NONCELEN > message.len() {
                        return Err(Error::Input);
                    }
                    // The nonce is never encrypted: at psk0 the only key that exists is the
                    // PSK-derived one that the nonce is there to randomize.
                    let mut nonce = [0_u8; NONCELEN];
                    self.rng.try_fill_bytes(&mut nonce)?;
                    message[byte_index..byte_index + NONCELEN].copy_from_slice(&nonce);
                    byte_index += NONCELEN;
                    self.symmetricstate.mix_hash(&nonce);
                    self.symmetricstate.mix_key(&nonce);
                },
                Token::Ekem | Token::Skem => {
                    let to_static = *token == Token::Skem;
                    let remote = if to_static { self.rs.get() } else { self.re.get() }
                        .ok_or(StateProblem::MissingKeyMaterial)?;

                    let mut secret_buf = [0_u8; MAXKEMSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    let mut ciphertext_buf = [0_u8; MAXKEMCTLEN];
                    let ciphertext = &mut ciphertext_buf[..ciphertext_len];
                    mlkem.encapsulator.encapsulate(
                        &mut *self.rng,
                        &remote[..pub_len],
                        secret,
                        ciphertext,
                    )?;

                    if to_static {
                        // `skem`: encrypted once a key exists.
                        let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                        if byte_index + ciphertext_len + tag_len > message.len() {
                            return Err(Error::Input);
                        }
                        byte_index += self
                            .symmetricstate
                            .encrypt_and_mix_hash(ciphertext, &mut message[byte_index..])?;
                    } else {
                        // `ekem`: always in clear.
                        if byte_index + ciphertext_len > message.len() {
                            return Err(Error::Input);
                        }
                        message[byte_index..byte_index + ciphertext_len]
                            .copy_from_slice(ciphertext);
                        byte_index += ciphertext_len;
                        self.symmetricstate.mix_hash(ciphertext);
                    }
                    self.symmetricstate.mix_key(secret);
                },
                // The "mlkem" modifier replaces or rejects every DH token.
                Token::Dh(_) => return Err(StateProblem::MissingKeyMaterial.into()),
            }
        }

        let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
        let target_len = byte_index + payload.len() + tag_len;
        if target_len > message.len() || target_len > MAXMSGLEN {
            return Err(Error::Input);
        }
        byte_index +=
            self.symmetricstate.encrypt_and_mix_hash(payload, &mut message[byte_index..])?;
        if self.pattern_position == (self.message_patterns.len() - 1) {
            self.symmetricstate.split(&mut self.cipherstates.0, &mut self.cipherstates.1);
        }
        Ok(byte_index)
    }

    /// `_read_message` for a handshake that uses the "mlkem" modifier. The caller has already
    /// checked the message length, the turn, and that the handshake is not finished.
    pub(crate) fn _read_message_mlkem(
        &mut self,
        message: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, Error> {
        let mlkem = self.mlkem.as_ref().ok_or(StateProblem::MissingKeyMaterial)?;
        let pub_len = mlkem.pub_len();
        let ciphertext_len = mlkem.e.ciphertext_len();
        let secret_len = mlkem.e.shared_secret_len();
        let last = self.pattern_position == (self.message_patterns.len() - 1);

        let mut ptr = message;
        for token in &self.message_patterns[self.pattern_position] {
            match *token {
                Token::E => {
                    if ptr.len() < pub_len {
                        return Err(Error::Input);
                    }
                    self.re[..pub_len].copy_from_slice(&ptr[..pub_len]);
                    ptr = &ptr[pub_len..];
                    self.symmetricstate.mix_hash(&self.re[..pub_len]);
                    // "Invalid public keys must abort the handshake": the key is checked as soon
                    // as it arrives, and not only when it is first encapsulated to.
                    mlkem.e.validate_pubkey(&self.re[..pub_len])?;
                    self.re.enable();
                },
                Token::S => {
                    let read_len = pub_len + if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if ptr.len() < read_len {
                        return Err(Error::Input);
                    }
                    self.symmetricstate
                        .decrypt_and_mix_hash(&ptr[..read_len], &mut self.rs[..pub_len])?;
                    ptr = &ptr[read_len..];
                    mlkem.e.validate_pubkey(&self.rs[..pub_len])?;
                    self.rs.enable();
                },
                Token::Psk(n) => match self.psks[usize::from(n)] {
                    Some(psk) => self.symmetricstate.mix_key_and_hash(&psk),
                    None => return Err(StateProblem::MissingPsk.into()),
                },
                Token::R => {
                    if ptr.len() < NONCELEN {
                        return Err(Error::Input);
                    }
                    let nonce = &ptr[..NONCELEN];
                    ptr = &ptr[NONCELEN..];
                    self.symmetricstate.mix_hash(nonce);
                    self.symmetricstate.mix_key(nonce);
                },
                Token::Ekem => {
                    let e = mlkem.e.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    if ptr.len() < ciphertext_len {
                        return Err(Error::Input);
                    }
                    let ciphertext = &ptr[..ciphertext_len];
                    ptr = &ptr[ciphertext_len..];
                    self.symmetricstate.mix_hash(ciphertext);

                    let mut secret_buf = [0_u8; MAXKEMSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    e.decapsulate(ciphertext, secret)?;
                    self.symmetricstate.mix_key(secret);
                },
                Token::Skem => {
                    let s = mlkem.s.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    let read_len =
                        ciphertext_len + if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if ptr.len() < read_len {
                        return Err(Error::Input);
                    }
                    let mut ciphertext_buf = [0_u8; MAXKEMCTLEN];
                    let ciphertext = &mut ciphertext_buf[..ciphertext_len];
                    self.symmetricstate.decrypt_and_mix_hash(&ptr[..read_len], ciphertext)?;
                    ptr = &ptr[read_len..];

                    let mut secret_buf = [0_u8; MAXKEMSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    s.decapsulate(ciphertext, secret)?;
                    self.symmetricstate.mix_key(secret);
                },
                // The "mlkem" modifier replaces or rejects every DH token.
                Token::Dh(_) => return Err(StateProblem::MissingKeyMaterial.into()),
            }
        }

        self.symmetricstate.decrypt_and_mix_hash(ptr, payload)?;
        if last {
            self.symmetricstate.split(&mut self.cipherstates.0, &mut self.cipherstates.1);
        }
        let payload_len = ptr.len() - if self.symmetricstate.has_key() { TAGLEN } else { 0 };
        Ok(payload_len)
    }
}
