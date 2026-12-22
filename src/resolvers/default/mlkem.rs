//! ML-KEM for the default resolver, from `libcrux-ml-kem`.

use libcrux_ml_kem::{
    MlKemCiphertext, MlKemKeyPair, MlKemPrivateKey, MlKemPublicKey, mlkem768, mlkem1024,
};

use crate::{
    Error,
    types::{Kem, Random},
};

/// Length of the ML-KEM key generation seed, `d || z` in FIPS 203.
const MLKEM_SEED_LEN: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;
/// Length of an ML-KEM shared secret, and of the encapsulation randomness `m` in FIPS 203.
const MLKEM_SHARED_SECRET_LEN: usize = libcrux_ml_kem::SHARED_SECRET_SIZE;
/// An ML-KEM shared secret.
type MlKemSecret = [u8; MLKEM_SHARED_SECRET_LEN];
/// An ML-KEM private key: the seed `d || z` of FIPS 203.
type MlKemSeed = [u8; MLKEM_SEED_LEN];

/// ML-KEM-768.
pub(super) fn mlkem768() -> impl Kem {
    KemMlKem::new(
        "MLKEM768",
        mlkem768::generate_key_pair,
        mlkem768::validate_public_key,
        mlkem768::encapsulate,
        mlkem768::decapsulate,
    )
}

/// ML-KEM-1024.
pub(super) fn mlkem1024() -> impl Kem {
    KemMlKem::new(
        "MLKEM1024",
        mlkem1024::generate_key_pair,
        mlkem1024::validate_public_key,
        mlkem1024::encapsulate,
        mlkem1024::decapsulate,
    )
}

/// Wraps `libcrux-ml-kem`'s implementation of one ML-KEM parameter set.
///
/// `libcrux` has a module of functions for each parameter set and no trait over them, so this
/// holds the functions of one. Their types determine the lengths: `SK` of `libcrux`'s expanded
/// private key, `PK` of the public key and `CT` of the ciphertext.
struct KemMlKem<const SK: usize, const PK: usize, const CT: usize> {
    name: &'static str,
    generate_key_pair: fn(MlKemSeed) -> MlKemKeyPair<SK, PK>,
    validate_public_key: fn(&MlKemPublicKey<PK>) -> bool,
    encapsulate: fn(&MlKemPublicKey<PK>, MlKemSecret) -> (MlKemCiphertext<CT>, MlKemSecret),
    decapsulate: fn(&MlKemPrivateKey<SK>, &MlKemCiphertext<CT>) -> MlKemSecret,
    seed: MlKemSeed,
    pubkey: [u8; PK],
    // `None` until a private key is set.
    key_pair: Option<MlKemKeyPair<SK, PK>>,
}

impl<const SK: usize, const PK: usize, const CT: usize> KemMlKem<SK, PK, CT> {
    fn new(
        name: &'static str,
        generate_key_pair: fn(MlKemSeed) -> MlKemKeyPair<SK, PK>,
        validate_public_key: fn(&MlKemPublicKey<PK>) -> bool,
        encapsulate: fn(&MlKemPublicKey<PK>, MlKemSecret) -> (MlKemCiphertext<CT>, MlKemSecret),
        decapsulate: fn(&MlKemPrivateKey<SK>, &MlKemCiphertext<CT>) -> MlKemSecret,
    ) -> Self {
        Self {
            name,
            generate_key_pair,
            validate_public_key,
            encapsulate,
            decapsulate,
            seed: [0_u8; MLKEM_SEED_LEN],
            pubkey: [0_u8; PK],
            key_pair: None,
        }
    }

    /// Decode a public key, with the checks of FIPS 203 section 7.2. `libcrux` does not make
    /// them when it encapsulates.
    fn decode_pubkey(&self, pubkey: &[u8]) -> Result<MlKemPublicKey<PK>, Error> {
        let key = MlKemPublicKey::try_from(pubkey).map_err(|_| Error::Kem)?;
        if (self.validate_public_key)(&key) { Ok(key) } else { Err(Error::Kem) }
    }
}

impl<const SK: usize, const PK: usize, const CT: usize> Kem for KemMlKem<SK, PK, CT> {
    fn name(&self) -> &'static str {
        self.name
    }

    fn pub_len(&self) -> usize {
        PK
    }

    fn priv_len(&self) -> usize {
        MLKEM_SEED_LEN
    }

    fn ciphertext_len(&self) -> usize {
        CT
    }

    fn shared_secret_len(&self) -> usize {
        MLKEM_SHARED_SECRET_LEN
    }

    fn set(&mut self, privkey: &[u8]) -> Result<(), Error> {
        self.seed = privkey.try_into().map_err(|_| Error::Kem)?;
        let key_pair = (self.generate_key_pair)(self.seed);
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
        self.decode_pubkey(pubkey).map(|_| ())
    }

    fn encapsulate(
        &self,
        rng: &mut dyn Random,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(), Error> {
        if shared_secret_out.len() != MLKEM_SHARED_SECRET_LEN || ciphertext_out.len() != CT {
            return Err(Error::Kem);
        }
        let key = self.decode_pubkey(pubkey)?;
        let mut randomness = [0_u8; MLKEM_SHARED_SECRET_LEN];
        rng.try_fill_bytes(&mut randomness)?;
        let (ciphertext, shared_secret) = (self.encapsulate)(&key, randomness);
        shared_secret_out.copy_from_slice(&shared_secret);
        ciphertext_out.copy_from_slice(ciphertext.as_ref());
        Ok(())
    }

    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<(), Error> {
        let key_pair = self.key_pair.as_ref().ok_or(Error::Kem)?;
        let decoded = MlKemCiphertext::try_from(ciphertext).map_err(|_| Error::Kem)?;
        if shared_secret_out.len() != MLKEM_SHARED_SECRET_LEN {
            return Err(Error::Kem);
        }
        // ML-KEM decapsulation never fails: a ciphertext that does not decrypt consistently
        // yields a pseudorandom secret, and the handshake then fails at the next AEAD check.
        let shared_secret = (self.decapsulate)(key_pair.private_key(), &decoded);
        shared_secret_out.copy_from_slice(&shared_secret);
        Ok(())
    }
}
