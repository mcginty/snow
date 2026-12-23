use crate::{
    cipherstate::CipherStates,
    constants::{CIPHERKEYLEN, MAXDHLEN, MAXMSGLEN, TAGLEN},
    error::{Error, StateProblem},
    handshakestate::HandshakeState,
    params::HandshakePattern,
    utils::Toggle,
};
use core::{convert::TryFrom, fmt};

/// A state machine encompassing the transport phase of a Noise session, using the two
/// `CipherState`s (for sending and receiving) that were spawned from the `SymmetricState`'s
/// `Split()` method, called after a handshake has been finished.
///
/// Also see: [the relevant Noise spec section](https://noiseprotocol.org/noise.html#the-handshakestate-object).
pub struct TransportState {
    cipherstates: CipherStates,
    pattern: HandshakePattern,
    pub_len: usize,
    rs: Toggle<[u8; MAXDHLEN]>,
    initiator: bool,
}

impl TransportState {
    pub(crate) fn new(handshake: HandshakeState) -> Result<Self, Error> {
        if !handshake.is_handshake_finished() {
            return Err(StateProblem::HandshakeNotFinished.into());
        }

        let pub_len = handshake.pub_len();
        let HandshakeState { cipherstates, params, rs, initiator, .. } = handshake;
        let pattern = params.handshake.pattern;

        Ok(TransportState { cipherstates, pattern, pub_len, rs, initiator })
    }

    /// Get the remote party's static public key, if available.
    ///
    /// Note: will return `None` if either the chosen Noise pattern
    /// doesn't necessitate a remote static key, *or* if the remote
    /// static key is not yet known (as can be the case in the `XX`
    /// pattern, for example).
    #[must_use]
    pub fn get_remote_static(&self) -> Option<&[u8]> {
        self.rs.get().map(|rs| &rs[..self.pub_len])
    }

    /// Construct a message from `plaintext`, and write it to the `message`
    /// buffer.
    ///
    /// Returns the number of bytes written to `message`.
    ///
    /// # Errors
    ///
    /// Will result in `Error::Input` if the size of the output exceeds the max
    /// message length in the Noise Protocol ([`MAXMSGLEN`], 65535 bytes).
    pub fn write_message(&mut self, payload: &[u8], message: &mut [u8]) -> Result<usize, Error> {
        self.write_message_with_additional_data(&[], payload, message)
    }

    /// Construct a message from `plaintext`, and write it to the `message`
    /// buffer. Additionally, the contents of `authtext` will be mixed into the
    /// authentication tag, such that the receiving side will also need to
    /// include it successful decryption and authentication.
    ///
    /// Returns the number of bytes written to `message`.
    ///
    /// # Errors
    ///
    /// Will result in `Error::Input` if the size of the output exceeds the max
    /// message length in the Noise Protocol ([`MAXMSGLEN`], 65535 bytes).
    pub fn write_message_with_additional_data(
        &mut self,
        authtext: &[u8],
        plaintext: &[u8],
        message: &mut [u8],
    ) -> Result<usize, Error> {
        if !self.initiator && self.pattern.is_oneway() {
            return Err(StateProblem::OneWay.into());
        } else if plaintext.len() + TAGLEN > MAXMSGLEN || plaintext.len() + TAGLEN > message.len() {
            return Err(Error::Input);
        }

        let cipher =
            if self.initiator { &mut self.cipherstates.0 } else { &mut self.cipherstates.1 };
        cipher.encrypt_ad(authtext, plaintext, message)
    }

    /// Read a noise message from `message` and write the payload to the `payload` buffer.
    ///
    /// Returns the number of bytes written to `payload`.
    ///
    /// # Errors
    /// Will result in `Error::Input` if the message is more than 65535 bytes.
    ///
    /// Will result in `Error::Decrypt` if the contents couldn't be decrypted and/or the
    /// authentication tag didn't verify.
    ///
    /// Will result in `StateProblem::Exhausted` if the max nonce overflows.
    pub fn read_message(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize, Error> {
        self.read_message_with_additional_data(&[], message, payload)
    }

    /// Read a noise message from `message` and write the payload to the
    /// `payload` buffer. Additionally, the contents of `authtext` will be mixed
    /// into the authentication tag, and must match the `authtext` provided
    /// during encryption.
    ///
    /// Returns the number of bytes written to `payload`.
    ///
    /// # Errors
    /// Will result in `Error::Input` if the message is more than 65535
    /// bytes.
    ///
    /// Will result in `Error::Decrypt` if the contents couldn't be decrypted
    /// and/or the authentication tag didn't verify.
    ///
    /// Will result in `StateProblem::Exhausted` if the max nonce overflows.
    pub fn read_message_with_additional_data(
        &mut self,
        authtext: &[u8],
        plaintext: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, Error> {
        if plaintext.len() > MAXMSGLEN {
            Err(Error::Input)
        } else if self.initiator && self.pattern.is_oneway() {
            Err(StateProblem::OneWay.into())
        } else {
            let cipher =
                if self.initiator { &mut self.cipherstates.1 } else { &mut self.cipherstates.0 };
            cipher.decrypt_ad(authtext, plaintext, payload)
        }
    }

    /// Generate a new key for the egress symmetric cipher according to Section 4.2
    /// of the Noise Specification. Synchronizing timing of rekey between initiator and
    /// responder is the responsibility of the application, as described in Section 11.3
    /// of the Noise Specification.
    pub fn rekey_outgoing(&mut self) {
        if self.initiator {
            self.cipherstates.rekey_initiator();
        } else {
            self.cipherstates.rekey_responder();
        }
    }

    /// Generate a new key for the ingress symmetric cipher according to Section 4.2
    /// of the Noise Specification. Synchronizing timing of rekey between initiator and
    /// responder is the responsibility of the application, as described in Section 11.3
    /// of the Noise Specification.
    pub fn rekey_incoming(&mut self) {
        if self.initiator {
            self.cipherstates.rekey_responder();
        } else {
            self.cipherstates.rekey_initiator();
        }
    }

    /// Set a new key for the one or both of the initiator-egress and responder-egress symmetric ciphers.
    pub fn rekey_manually(
        &mut self,
        initiator: Option<&[u8; CIPHERKEYLEN]>,
        responder: Option<&[u8; CIPHERKEYLEN]>,
    ) {
        if let Some(key) = initiator {
            self.rekey_initiator_manually(key);
        }
        if let Some(key) = responder {
            self.rekey_responder_manually(key);
        }
    }

    /// Set a new key for the initiator-egress symmetric cipher.
    pub fn rekey_initiator_manually(&mut self, key: &[u8; CIPHERKEYLEN]) {
        self.cipherstates.rekey_initiator_manually(key);
    }

    /// Set a new key for the responder-egress symmetric cipher.
    pub fn rekey_responder_manually(&mut self, key: &[u8; CIPHERKEYLEN]) {
        self.cipherstates.rekey_responder_manually(key);
    }

    /// Set the forthcoming *inbound* nonce value. Useful for using noise on lossy transports.
    pub fn set_receiving_nonce(&mut self, nonce: u64) {
        if self.initiator {
            self.cipherstates.1.set_nonce(nonce);
        } else {
            self.cipherstates.0.set_nonce(nonce);
        }
    }

    /// Get the forthcoming inbound nonce value.
    ///
    /// # Errors
    ///
    /// Will result in `Error::State` if not in transport mode.
    #[must_use]
    pub fn receiving_nonce(&self) -> u64 {
        if self.initiator {
            self.cipherstates.1.nonce()
        } else {
            self.cipherstates.0.nonce()
        }
    }

    /// Get the forthcoming outbound nonce value.
    ///
    /// # Errors
    ///
    /// Will result in `Error::State` if not in transport mode.
    #[must_use]
    pub fn sending_nonce(&self) -> u64 {
        if self.initiator {
            self.cipherstates.0.nonce()
        } else {
            self.cipherstates.1.nonce()
        }
    }

    /// Check if this session was started with the "initiator" role.
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }
}

impl fmt::Debug for TransportState {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("TransportState").finish()
    }
}

impl TryFrom<HandshakeState> for TransportState {
    type Error = Error;

    fn try_from(old: HandshakeState) -> Result<Self, Self::Error> {
        TransportState::new(old)
    }
}
