#![allow(clippy::enum_glob_use)]

//! All structures related to Noise parameter definitions (cryptographic primitive choices, protocol
//! patterns/names)

#[cfg(not(feature = "std"))]
use alloc::{borrow::ToOwned, string::String};

use crate::error::{Error, PatternProblem};
use core::str::FromStr;
mod patterns;

pub use self::patterns::{
    HandshakeChoice, HandshakeModifier, HandshakeModifierList, HandshakePattern,
    SUPPORTED_HANDSHAKE_PATTERNS,
};

pub(crate) use self::patterns::{DhToken, HandshakeTokens, MessagePatterns, Token};

/// I recommend you choose `Noise`.
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum BaseChoice {
    /// Ole' faithful.
    Noise,
}

impl FromStr for BaseChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use self::BaseChoice::*;
        match s {
            "Noise" => Ok(Noise),
            _ => Err(PatternProblem::UnsupportedBaseType.into()),
        }
    }
}

/// Which Diffie-Hellman primitive to use. One of `25519` or `448`, per the spec.
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum DHChoice {
    /// The Curve25519 elliptic curve.
    Curve25519,
    /// The Curve448 elliptic curve.
    Curve448,
    #[cfg(feature = "p256")]
    /// The P-256 elliptic curve.
    P256,
    #[cfg(feature = "p521")]
    /// The P-521 elliptic curve.
    P521,
    /// No DH function at all: an "mlkem" protocol that names only a KEM (e.g. `MLKEM768`), and
    /// not a hybrid of a KEM and a DH function (e.g. `MLKEM768+25519`).
    #[cfg(feature = "mlkem")]
    NoDh,
}

impl FromStr for DHChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use self::DHChoice::*;
        match s {
            "25519" => Ok(Curve25519),
            "448" => Ok(Curve448),
            #[cfg(feature = "p256")]
            "P256" => Ok(P256),
            #[cfg(feature = "p521")]
            "P521" => Ok(P521),
            _ => Err(PatternProblem::UnsupportedDhType.into()),
        }
    }
}

/// Which key encapsulation mechanism an "mlkem" protocol uses: `MLKEM768` or `MLKEM1024`, both
/// defined in FIPS 203.
#[cfg(feature = "mlkem")]
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum KemChoice {
    /// ML-KEM-768.
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

#[cfg(feature = "mlkem")]
impl FromStr for KemChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use self::KemChoice::*;
        match s {
            "MLKEM768" => Ok(MlKem768),
            "MLKEM1024" => Ok(MlKem1024),
            _ => Err(PatternProblem::UnsupportedKemType.into()),
        }
    }
}

/// One of `ChaChaPoly` or `AESGCM`, per the spec.
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum CipherChoice {
    /// The ChaCha20Poly1305 AEAD.
    ChaChaPoly,
    #[cfg(feature = "use-xchacha20poly1305")]
    /// The XChaCha20Poly1305 AEAD, an extended nonce variant of ChaCha20Poly1305.
    /// This variant is hidden behind a feature flag to highlight that it is not in the
    /// official specification of the Noise Protocol.
    XChaChaPoly,
    /// The AES-GCM AEAD.
    AESGCM,
}

impl FromStr for CipherChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use self::CipherChoice::*;
        match s {
            "ChaChaPoly" => Ok(ChaChaPoly),
            #[cfg(feature = "use-xchacha20poly1305")]
            "XChaChaPoly" => Ok(XChaChaPoly),
            "AESGCM" => Ok(AESGCM),
            _ => Err(PatternProblem::UnsupportedCipherType.into()),
        }
    }
}

/// One of the supported SHA-family or BLAKE-family hash choices, per the spec.
#[derive(PartialEq, Copy, Clone, Debug)]
pub enum HashChoice {
    /// The SHA-256 hash function.
    SHA256,
    /// The SHA-512 hash function.
    SHA512,
    /// The BLAKE2s hash function, designed to be more efficient on 8-bit to 32-bit
    /// architectures.
    Blake2s,
    /// The BLAKE2b hash function, designed to be more efficient on 64-bit architectures.
    Blake2b,
    #[cfg(feature = "use-blake3")]
    /// The BLAKE3 hash function, designed to be more efficient than BLAKE2 through,
    /// in part, parallelism and a reduced round count.
    Blake3,
}

impl FromStr for HashChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use self::HashChoice::*;
        match s {
            "SHA256" => Ok(SHA256),
            "SHA512" => Ok(SHA512),
            "BLAKE2s" => Ok(Blake2s),
            "BLAKE2b" => Ok(Blake2b),
            #[cfg(feature = "use-blake3")]
            "BLAKE3" => Ok(Blake3),
            _ => Err(PatternProblem::UnsupportedHashType.into()),
        }
    }
}

/// The set of choices (as specified in the Noise spec) that constitute a full protocol definition.
///
/// See: [Chapter 8: Protocol names and modifiers](https://noiseprotocol.org/noise.html#protocol-names-and-modifiers).
///
/// # Examples
///
/// From a string definition:
///
/// ```
/// # use snow::params::*;
///
/// let params: NoiseParams = "Noise_XX_25519_AESGCM_SHA256".parse().unwrap();
/// ```
#[derive(PartialEq, Clone, Debug)]
#[allow(clippy::module_name_repetitions)]
pub struct NoiseParams {
    /// The full pattern string.
    pub name: String,
    /// In this case, always `Noise`.
    pub base: BaseChoice,
    /// The pattern's handshake choice (e.g. `XX`).
    pub handshake: HandshakeChoice,
    /// The pattern's DH choice (e.g. `25519`).
    pub dh: DHChoice,
    /// The pattern's KEM choice (e.g. `MLKEM768`), which a protocol has if and only if it uses
    /// the "mlkem" modifier. `dh` is then the DH function the KEM is combined with, or
    /// [`DHChoice::NoDh`].
    #[cfg(feature = "mlkem")]
    pub kem: Option<KemChoice>,
    /// The pattern's cipher choice (e.g. `AESGCM`).
    pub cipher: CipherChoice,
    /// The pattern's hash choice (e.g. `SHA256`).
    pub hash: HashChoice,
}

impl NoiseParams {
    /// Construct a new `NoiseParams` via specifying enums directly.
    #[must_use]
    pub fn new(
        name: String,
        base: BaseChoice,
        handshake: HandshakeChoice,
        dh: DHChoice,
        cipher: CipherChoice,
        hash: HashChoice,
    ) -> Self {
        NoiseParams {
            name,
            base,
            handshake,
            dh,
            #[cfg(feature = "mlkem")]
            kem: None,
            cipher,
            hash,
        }
    }

    /// Parse the public-key section of a protocol name.
    ///
    /// * Plain Noise: a DH name (`25519`).
    /// * "mlkem" modifier: an ML-KEM name, optionally followed by a DH name to make a hybrid
    ///   (`MLKEM768` or `MLKEM768+25519`).
    #[cfg(feature = "mlkem")]
    fn parse_dh_section(
        handshake: &HandshakeChoice,
        section: &str,
    ) -> Result<(DHChoice, Option<KemChoice>), Error> {
        if !handshake.is_mlkem() {
            return Ok((section.parse()?, None));
        }
        let (kem, dh) = match section.split_once('+') {
            Some((kem, dh)) => (kem, dh.parse()?),
            None => (section, DHChoice::NoDh),
        };
        Ok((dh, Some(kem.parse()?)))
    }
}

impl FromStr for NoiseParams {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut split = s.split('_');
        let base = split.next().ok_or(PatternProblem::TooFewParameters)?.parse()?;
        let handshake: HandshakeChoice =
            split.next().ok_or(PatternProblem::TooFewParameters)?.parse()?;
        let dh_section = split.next().ok_or(PatternProblem::TooFewParameters)?;
        #[cfg(not(feature = "mlkem"))]
        let dh = dh_section.parse()?;
        #[cfg(feature = "mlkem")]
        let (dh, kem) = Self::parse_dh_section(&handshake, dh_section)?;
        let cipher = split.next().ok_or(PatternProblem::TooFewParameters)?.parse()?;
        let hash = split.next().ok_or(PatternProblem::TooFewParameters)?.parse()?;
        if split.next().is_some() {
            return Err(PatternProblem::TooManyParameters.into());
        }

        #[allow(unused_mut)]
        let mut params = NoiseParams::new(s.to_owned(), base, handshake, dh, cipher, hash);
        #[cfg(feature = "mlkem")]
        {
            params.kem = kem;
        }
        Ok(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::TryFrom;

    #[test]
    fn test_simple_handshake() {
        let _: HandshakePattern = "XX".parse().unwrap();
    }

    #[test]
    fn test_basic() {
        let p: NoiseParams = "Noise_XX_25519_AESGCM_SHA256".parse().unwrap();
        assert_eq!(p.handshake.modifiers.list, []);
    }

    #[test]
    #[cfg(feature = "p256")]
    fn test_p256() {
        let p: NoiseParams = "Noise_XX_P256_AESGCM_SHA256".parse().unwrap();
        assert_eq!(p.dh, DHChoice::P256);
    }

    #[test]
    #[cfg(feature = "p521")]
    fn test_p521() {
        let p: NoiseParams = "Noise_XX_P521_AESGCM_SHA512".parse().unwrap();
        assert_eq!(p.dh, DHChoice::P521);
    }

    #[test]
    fn test_basic_deferred() {
        let p: NoiseParams = "Noise_X1X1_25519_AESGCM_SHA256".parse().unwrap();
        assert_eq!(p.handshake.modifiers.list, []);
    }

    #[test]
    fn test_fallback_mod() {
        let p: NoiseParams = "Noise_XXfallback_25519_AESGCM_SHA256".parse().unwrap();
        assert_eq!(p.handshake.modifiers.list[0], HandshakeModifier::Fallback);
    }

    #[test]
    fn test_psk_fallback_mod() {
        let p: NoiseParams = "Noise_XXfallback+psk0_25519_AESGCM_SHA256".parse().unwrap();
        assert_eq!(p.handshake.modifiers.list.len(), 2);
    }

    #[test]
    fn test_single_psk_mod() {
        let p: NoiseParams = "Noise_XXpsk0_25519_AESGCM_SHA256".parse().unwrap();
        match p.handshake.modifiers.list[0] {
            HandshakeModifier::Psk(0) => {},
            _ => panic!("modifier isn't as expected!"),
        }
    }

    #[test]
    fn test_multi_psk_mod() {
        use self::HandshakeModifier::*;

        let p: NoiseParams = "Noise_XXpsk0+psk1+psk2_25519_AESGCM_SHA256".parse().unwrap();
        let mods = p.handshake.modifiers.list;
        match (mods[0], mods[1], mods[2]) {
            (Psk(0), Psk(1), Psk(2)) => {},
            _ => panic!("modifiers weren't as expected! actual: {mods:?}"),
        }
    }

    #[test]
    fn test_duplicate_psk_mod() {
        assert!("Noise_XXfallback+psk1_25519_AESGCM_SHA256".parse::<NoiseParams>().is_ok());
        assert_eq!(
            Error::Pattern(PatternProblem::DuplicateModifier),
            "Noise_XXfallback+fallback_25519_AESGCM_SHA256".parse::<NoiseParams>().unwrap_err()
        );
        assert_eq!(
            Error::Pattern(PatternProblem::DuplicateModifier),
            "Noise_XXpsk1+psk1_25519_AESGCM_SHA256".parse::<NoiseParams>().unwrap_err()
        );
    }

    #[test]
    fn test_modified_psk_handshake() {
        let p: NoiseParams = "Noise_XXpsk0_25519_AESGCM_SHA256".parse().unwrap();
        let tokens = HandshakeTokens::try_from(&p.handshake).unwrap();
        match tokens.msg_patterns[0][0] {
            Token::Psk(_) => {},
            _ => panic!("missing token!"),
        }
    }

    #[test]
    fn test_modified_multi_psk_handshake() {
        let p: NoiseParams = "Noise_XXpsk0+psk2_25519_AESGCM_SHA256".parse().unwrap();

        let tokens = HandshakeTokens::try_from(&p.handshake).unwrap();

        match tokens.msg_patterns[0][0] {
            Token::Psk(_) => {},
            _ => panic!("missing token!"),
        }

        let second = &tokens.msg_patterns[1];
        match second[second.len() - 1] {
            Token::Psk(_) => {},
            _ => panic!("missing token!"),
        }
    }

    #[test]
    fn test_invalid_psk_handshake() {
        let p: NoiseParams = "Noise_XXpsk9_25519_AESGCM_SHA256".parse().unwrap();

        assert_eq!(
            Error::Pattern(PatternProblem::InvalidPsk),
            HandshakeTokens::try_from(&p.handshake).unwrap_err()
        );
    }

    #[test]
    fn test_extraneous_string_data() {
        assert_eq!(
            Error::Pattern(PatternProblem::TooManyParameters),
            "Noise_XXpsk0_25519_AESGCM_SHA256_HackThePlanet".parse::<NoiseParams>().unwrap_err()
        );
    }
}

#[cfg(all(test, feature = "mlkem"))]
mod mlkem_tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use alloc::{format, string::String, vec, vec::Vec};
    use core::convert::TryFrom;

    /// Render a pattern the way `NoiseMLKEM.md` writes it, with messages separated by " / ".
    fn render(handshake: &str) -> Result<String, Error> {
        let choice: HandshakeChoice = handshake.parse()?;
        let tokens = HandshakeTokens::try_from(&choice)?;
        let name = |token: &Token| match *token {
            Token::E => "e".to_owned(),
            Token::S => "s".to_owned(),
            Token::Psk(_) => "psk".to_owned(),
            Token::Ekem => "ekem".to_owned(),
            Token::Skem => "skem".to_owned(),
            Token::R => "r".to_owned(),
            Token::Dh(dh) => format!("{dh:?}").to_lowercase(),
        };
        let list = |tokens: &[Token]| tokens.iter().map(name).collect::<Vec<_>>().join(", ");
        let mut lines = vec![];
        if !tokens.premsg_pattern_i.is_empty() {
            lines.push(format!("-> {}", list(tokens.premsg_pattern_i)));
        }
        if !tokens.premsg_pattern_r.is_empty() {
            lines.push(format!("<- {}", list(tokens.premsg_pattern_r)));
        }
        if !lines.is_empty() {
            lines.push("...".to_owned());
        }
        for (i, msg) in tokens.msg_patterns.iter().enumerate() {
            lines.push(format!("{} {}", if i % 2 == 0 { "->" } else { "<-" }, list(msg)));
        }
        Ok(lines.join(" / "))
    }

    /// The 13 patterns of `NoiseMLKEM.md`, in the order the draft lists them.
    const DRAFT_TABLE: &[(&str, &str)] = &[
        ("Nmlkem", "<- s / ... / -> skem"),
        ("NNmlkem", "-> e / <- ekem"),
        ("NKmlkem", "<- s / ... / -> e, skem / <- ekem"),
        ("NX1mlkem", "-> e / <- ekem, s / -> skem"),
        ("X1Nmlkem", "-> e / <- ekem / -> s / <- skem"),
        ("X1Kmlkem", "<- s / ... / -> e, skem / <- ekem / -> s / <- skem"),
        ("X1X1mlkem", "-> e / <- ekem, s / -> skem, s / <- skem"),
        ("KNmlkem", "-> s / ... / -> e / <- ekem, skem"),
        ("KKnoss+mlkem", "-> s / <- s / ... / -> e, skem / <- ekem, skem"),
        ("KX1mlkem", "-> s / ... / -> e / <- ekem, skem, s / -> skem"),
        ("INmlkem", "-> e, s / <- ekem, skem"),
        ("IKnoss+mlkem", "<- s / ... / -> e, skem, s / <- ekem, skem"),
        ("IX1mlkem", "-> e, s / <- ekem, skem, s / -> skem"),
    ];

    #[test]
    fn draft_table_follows_from_the_rules() {
        for (name, expected) in DRAFT_TABLE {
            assert_eq!(render(name).unwrap(), *expected, "{name}");
        }
    }

    #[test]
    fn rules_admit_exactly_the_draft_patterns() {
        let mut admitted = vec![];
        for pattern in SUPPORTED_HANDSHAKE_PATTERNS {
            for noss in ["", "noss+"] {
                let name = format!("{}{noss}mlkem", pattern.as_str());
                if render(&name).is_ok() {
                    admitted.push(name);
                }
            }
        }
        let mut expected: Vec<String> = DRAFT_TABLE.iter().map(|(n, _)| (*n).to_owned()).collect();
        admitted.sort();
        expected.sort();
        assert_eq!(admitted, expected);
    }

    #[test]
    fn every_psk_gets_a_nonce() {
        assert_eq!(render("NNpsk0+mlkem").unwrap(), "-> psk, r, e / <- ekem");
        assert_eq!(render("NKpsk1+mlkem").unwrap(), "<- s / ... / -> e, skem, psk, r / <- ekem");
        assert_eq!(render("Npsk0+mlkem").unwrap(), "<- s / ... / -> psk, r, skem");
        assert_eq!(render("Npsk1+mlkem").unwrap(), "<- s / ... / -> skem, psk, r");
        // Later messages too: the responder sends the nonce for psk2 and psk4, the initiator
        // for psk3.
        assert_eq!(render("NNpsk2+mlkem").unwrap(), "-> e / <- ekem, psk, r");
        assert_eq!(
            render("IKnoss+psk2+mlkem").unwrap(),
            "<- s / ... / -> e, skem, s / <- ekem, skem, psk, r"
        );
        assert_eq!(render("X1Npsk3+mlkem").unwrap(), "-> e / <- ekem / -> s, psk, r / <- skem");
        assert_eq!(render("X1Npsk4+mlkem").unwrap(), "-> e / <- ekem / -> s / <- skem, psk, r");
        // Several psk tokens: one nonce each, including two in the first message.
        assert_eq!(render("NNpsk0+psk1+mlkem").unwrap(), "-> psk, r, e, psk, r / <- ekem");
        assert_eq!(render("NNpsk0+psk2+mlkem").unwrap(), "-> psk, r, e / <- ekem, psk, r");
    }

    #[test]
    fn mlkem_must_be_the_last_modifier() {
        for name in ["NNmlkem+psk0", "NNmlkem+psk2", "KKmlkem+noss"] {
            assert_eq!(
                render(name).unwrap_err(),
                Error::Pattern(PatternProblem::MlkemModifierNotLast),
                "{name}"
            );
        }
    }

    #[test]
    fn unsupported_patterns_are_rejected() {
        for name in ["XXmlkem", "IKmlkem", "KKmlkem", "NXmlkem", "XNmlkem", "Kmlkem", "Xmlkem"] {
            assert_eq!(
                render(name).unwrap_err(),
                Error::Pattern(PatternProblem::MlkemUnsupportedPattern),
                "{name}"
            );
        }
        for name in ["NNnoss+mlkem", "Knoss+mlkem", "Xnoss+mlkem", "XXnoss"] {
            assert_eq!(
                render(name).unwrap_err(),
                Error::Pattern(PatternProblem::NossUnsupportedPattern),
                "{name}"
            );
        }
    }

    #[test]
    fn noss_alone_removes_ss() {
        assert_eq!(render("KKnoss").unwrap(), "-> s / <- s / ... / -> e, es / <- e, ee, se");
    }

    #[test]
    fn protocol_names() {
        let p: NoiseParams = "Noise_NX1mlkem_MLKEM1024+448_ChaChaPoly_SHA512".parse().unwrap();
        assert_eq!((p.dh, p.kem), (DHChoice::Curve448, Some(KemChoice::MlKem1024)));

        let p: NoiseParams = "Noise_IKnoss+psk0+mlkem_MLKEM768_AESGCM_SHA256".parse().unwrap();
        assert_eq!((p.dh, p.kem), (DHChoice::NoDh, Some(KemChoice::MlKem768)));

        let p: NoiseParams = "Noise_NNmlkem_MLKEM1024+25519_AESGCM_SHA256".parse().unwrap();
        assert_eq!((p.dh, p.kem), (DHChoice::Curve25519, Some(KemChoice::MlKem1024)));

        // The KEM comes first in an "mlkem" name, and a KEM is required.
        let parse = str::parse::<NoiseParams>;
        assert_eq!(
            parse("Noise_NNmlkem_25519+MLKEM768_ChaChaPoly_SHA256").unwrap_err(),
            Error::Pattern(PatternProblem::UnsupportedDhType)
        );
        assert_eq!(
            parse("Noise_NNmlkem_25519_ChaChaPoly_SHA256").unwrap_err(),
            Error::Pattern(PatternProblem::UnsupportedKemType)
        );
        // An ML-KEM name without the modifier is not a protocol.
        assert!(parse("Noise_NN_MLKEM768_ChaChaPoly_SHA256").is_err());
        assert!(parse("Noise_NN_MLKEM768+25519_ChaChaPoly_SHA256").is_err());
        // A plain protocol has no KEM.
        assert_eq!(parse("Noise_NN_25519_ChaChaPoly_SHA256").unwrap().kem, None);
    }
}
