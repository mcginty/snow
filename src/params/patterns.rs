#![allow(clippy::enum_glob_use)]

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};

use crate::error::{Error, PatternProblem};
use core::{convert::TryFrom, str::FromStr};

/// A small helper macro that behaves similar to the `vec![]` standard macro,
/// except it allocates a bit extra to avoid resizing.
macro_rules! message_vec {
    ($($item:expr),*) => ({
        let token_groups: &[&[Token]] = &[$($item),*];
        let mut vec: MessagePatterns = Vec::with_capacity(10);
        for group in token_groups {
            let mut inner = Vec::with_capacity(10);
            inner.extend_from_slice(group);
            vec.push(inner);
        }
        vec
    });
}

/// This macro is specifically a helper to generate the enum of all handshake
/// patterns in a less error-prone way.
///
/// While rust macros can be really difficult to read, it felt too sketchy to hand-
/// write a growing list of str -> enum variant match statements.
macro_rules! pattern_enum {
    // NOTE: see https://danielkeep.github.io/tlborm/book/mbe-macro-rules.html and
    // https://doc.rust-lang.org/rust-by-example/macros.html for a great overview
    // of `macro_rules!`.
    ($name:ident {
        $($variant:ident),* $(,)*
    }) => {
        /// One of the patterns as defined in the
        /// [Handshake Pattern](https://noiseprotocol.org/noise.html#handshake-patterns)
        /// section.
        #[allow(missing_docs)]
        #[derive(Copy, Clone, PartialEq, Debug)]
        pub enum $name {
            $($variant),*,
        }

        impl FromStr for $name {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                use self::$name::*;
                match s {
                    $(
                        stringify!($variant) => Ok($variant)
                    ),
                    *,
                    _    => return Err(PatternProblem::UnsupportedHandshakeType.into())
                }
            }
        }

        impl $name {
            /// The equivalent of the `ToString` trait, but for `&'static str`.
            #[must_use] pub fn as_str(self) -> &'static str {
                use self::$name::*;
                match self {
                    $(
                        $variant => stringify!($variant)
                    ),
                    *
                }
            }
        }

        #[doc(hidden)]
        pub const SUPPORTED_HANDSHAKE_PATTERNS: &'static [$name] = &[$($name::$variant),*];
    }
}

/// The tokens which describe patterns involving DH calculations.
///
/// See: <https://noiseprotocol.org/noise.html#handshake-patterns>
#[derive(Copy, Clone, PartialEq, Debug)]
pub(crate) enum DhToken {
    Ee,
    Es,
    Se,
    Ss,
}

/// The tokens which describe message patterns.
///
/// See: <https://noiseprotocol.org/noise.html#handshake-patterns>
#[derive(Copy, Clone, PartialEq, Debug)]
pub(crate) enum Token {
    E,
    S,
    Dh(DhToken),
    Psk(u8),
    /// "mlkem" modifier: a KEM ciphertext encapsulated to the recipient's ephemeral key.
    #[cfg(feature = "mlkem")]
    Ekem,
    /// "mlkem" modifier: a KEM ciphertext encapsulated to the recipient's static key.
    #[cfg(feature = "mlkem")]
    Skem,
    /// "mlkem" modifier: a random nonce that randomizes a PSK-derived key.
    #[cfg(feature = "mlkem")]
    R,
}

// See the documentation in the macro above.
pattern_enum! {
    HandshakePattern {
        // 7.4. One-way handshake patterns
        N, X, K,

        // 7.5. Interactive handshake patterns (fundamental)
        NN, NK, NX, XN, XK, XX, KN, KK, KX, IN, IK, IX,

        // 7.6. Interactive handshake patterns (deferred)
        NK1, NX1, X1N, X1K, XK1, X1K1, X1X, XX1, X1X1, K1N, K1K, KK1, K1K1, K1X,
        KX1, K1X1, I1N, I1K, IK1, I1K1, I1X, IX1, I1X1
    }
}

impl HandshakePattern {
    /// If the protocol is one-way only
    ///
    /// See: <https://noiseprotocol.org/noise.html#one-way-handshake-patterns>
    #[must_use]
    pub fn is_oneway(self) -> bool {
        matches!(self, N | X | K)
    }

    /// Whether this pattern requires a long-term static key.
    #[must_use]
    pub fn needs_local_static_key(self, initiator: bool) -> bool {
        if initiator {
            !matches!(self, N | NN | NK | NX | NK1 | NX1)
        } else {
            !matches!(self, NN | XN | KN | IN | X1N | K1N | I1N)
        }
    }

    /// Whether this pattern demands a remote public key pre-message.
    #[rustfmt::skip]
    #[must_use]    pub fn need_known_remote_pubkey(self, initiator: bool) -> bool {
        if initiator {
            matches!(
                self,
                N | K | X | NK | XK | KK | IK | NK1 | X1K | XK1 | X1K1 | K1K | KK1 | K1K1 | I1K | IK1 | I1K1
            )
        } else {
            matches!(
                self,
                K | KN | KK | KX | K1N | K1K | KK1 | K1K1 | K1X | KX1 | K1X1
            )
        }
    }
}

/// A modifier applied to the base pattern as defined in the Noise spec.
#[derive(Copy, Clone, PartialEq, Debug)]
pub enum HandshakeModifier {
    /// Insert a PSK to mix at the associated position
    Psk(u8),

    /// Modify the base pattern to its "fallback" form
    Fallback,

    /// Remove the `ss` token from the base pattern.
    #[cfg(feature = "mlkem")]
    Noss,

    /// Replace the pattern's DH key agreements with KEM encapsulations, per
    /// [NoiseMLKEM](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md).
    #[cfg(feature = "mlkem")]
    Mlkem,
}

impl FromStr for HandshakeModifier {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            s if s.starts_with("psk") => {
                Ok(HandshakeModifier::Psk(s[3..].parse().map_err(|_| PatternProblem::InvalidPsk)?))
            },
            "fallback" => Ok(HandshakeModifier::Fallback),
            #[cfg(feature = "mlkem")]
            "noss" => Ok(HandshakeModifier::Noss),
            #[cfg(feature = "mlkem")]
            "mlkem" => Ok(HandshakeModifier::Mlkem),
            _ => Err(PatternProblem::UnsupportedModifier.into()),
        }
    }
}

/// Handshake modifiers that will be used during key exchange handshake.
#[derive(Clone, PartialEq, Debug)]
pub struct HandshakeModifierList {
    /// List of parsed modifiers.
    pub list: Vec<HandshakeModifier>,
}

impl FromStr for HandshakeModifierList {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            Ok(HandshakeModifierList { list: vec![] })
        } else {
            let modifier_names = s.split('+');
            let mut modifiers = vec![];
            for modifier_name in modifier_names {
                let modifier: HandshakeModifier = modifier_name.parse()?;
                if modifiers.contains(&modifier) {
                    return Err(Error::Pattern(PatternProblem::DuplicateModifier));
                }
                modifiers.push(modifier);
            }
            Ok(HandshakeModifierList { list: modifiers })
        }
    }
}

/// The pattern/modifier combination choice (no primitives specified)
/// for a full noise protocol definition.
#[derive(Clone, PartialEq, Debug)]
pub struct HandshakeChoice {
    /// The base pattern itself
    pub pattern: HandshakePattern,

    /// The modifier(s) requested for the base pattern
    pub modifiers: HandshakeModifierList,
}

impl HandshakeChoice {
    /// Whether the handshake choice includes one or more PSK modifiers.
    #[must_use]
    pub fn is_psk(&self) -> bool {
        for modifier in &self.modifiers.list {
            if let HandshakeModifier::Psk(_) = *modifier {
                return true;
            }
        }
        false
    }

    /// Whether the handshake choice includes the fallback modifier.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        self.modifiers.list.contains(&HandshakeModifier::Fallback)
    }

    /// Whether the handshake choice includes the mlkem modifier.
    #[cfg(feature = "mlkem")]
    #[must_use]
    pub fn is_mlkem(&self) -> bool {
        self.modifiers.list.contains(&HandshakeModifier::Mlkem)
    }

    /// Parse and split a base `HandshakePattern` from its optional modifiers
    fn parse_pattern_and_modifier(s: &str) -> Result<(HandshakePattern, &str), Error> {
        for i in (1..=4).rev() {
            if s.len() > i - 1
                && s.is_char_boundary(i)
                && let Ok(p) = s[..i].parse()
            {
                return Ok((p, &s[i..]));
            }
        }

        Err(PatternProblem::UnsupportedHandshakeType.into())
    }
}

impl FromStr for HandshakeChoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (pattern, remainder) = Self::parse_pattern_and_modifier(s)?;
        let modifiers = remainder.parse()?;

        Ok(HandshakeChoice { pattern, modifiers })
    }
}

type PremessagePatterns = &'static [Token];
pub(crate) type MessagePatterns = Vec<Vec<Token>>;

/// The defined token patterns for a given handshake.
///
/// See: <https://noiseprotocol.org/noise.html#handshake-patterns>
#[derive(Debug)]
pub(crate) struct HandshakeTokens {
    pub premsg_pattern_i: PremessagePatterns,
    pub premsg_pattern_r: PremessagePatterns,
    pub msg_patterns: MessagePatterns,
}

use self::{DhToken::*, HandshakePattern::*, Token::*};

struct Patterns(PremessagePatterns, PremessagePatterns, MessagePatterns);
impl From<(PremessagePatterns, PremessagePatterns, MessagePatterns)> for Patterns {
    fn from(value: (PremessagePatterns, PremessagePatterns, MessagePatterns)) -> Self {
        Patterns(value.0, value.1, value.2)
    }
}
impl Patterns {
    #[cfg(feature = "mlkem")]
    fn has_ss(&self) -> bool {
        self.2.iter().any(|msg| msg.contains(&Dh(Ss)))
    }
}

impl<'a> TryFrom<&'a HandshakeChoice> for HandshakeTokens {
    type Error = Error;

    // We're going to ignore the clippy warnings here about this function being too long because
    // it's essentially a lookup table and not problematic complex logic.
    #[allow(clippy::cognitive_complexity)]
    #[allow(clippy::too_many_lines)]
    fn try_from(handshake: &'a HandshakeChoice) -> Result<Self, Self::Error> {
        #[rustfmt::skip]
        let mut patterns: Patterns = match handshake.pattern {
            N  => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es)]]
            ),
            K  => (
                static_slice![Token: S],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es), Dh(Ss)]]
            ),
            X  => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es), S, Dh(Ss)]]
            ),
            NN => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee)]]
            ),
            NK => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es)], &[E, Dh(Ee)]]
            ),
            NX => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S, Dh(Es)]]
            ),
            XN => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee)], &[S, Dh(Se)]]
            ),
            XK => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es)], &[E, Dh(Ee)], &[S, Dh(Se)]]
            ),
            XX => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S, Dh(Es)], &[S, Dh(Se)]],
            ),
            KN => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), Dh(Se)]],
            ),
            KK => (
                static_slice![Token: S],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es), Dh(Ss)], &[E, Dh(Ee), Dh(Se)]],
            ),
            KX => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), Dh(Se), S, Dh(Es)]],
            ),
            IN => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee), Dh(Se)]],
            ),
            IK => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es), S, Dh(Ss)], &[E, Dh(Ee), Dh(Se)]],
            ),
            IX => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee), Dh(Se), S, Dh(Es)]],
            ),
            NK1 => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E], &[E, Dh(Ee), Dh(Es)]],
            ),
            NX1 => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S], &[Dh(Es)]]
            ),
            X1N => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee)], &[S], &[Dh(Se)]]
            ),
            X1K => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es)], &[E, Dh(Ee)], &[S], &[Dh(Se)]]
            ),
            XK1 => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E], &[E, Dh(Ee), Dh(Es)], &[S, Dh(Se)]]
            ),
            X1K1 => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E], &[E, Dh(Ee), Dh(Es)], &[S], &[Dh(Se)]]
            ),
            X1X => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S, Dh(Es)], &[S], &[Dh(Se)]],
            ),
            XX1 => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S], &[Dh(Es), S, Dh(Se)]],
            ),
            X1X1 => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S], &[Dh(Es), S], &[Dh(Se)]],
            ),
            K1N => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee)], &[Dh(Se)]],
            ),
            K1K => (
                static_slice![Token: S],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es)], &[E, Dh(Ee)], &[Dh(Se)]],
            ),
            KK1 => (
                static_slice![Token: S],
                static_slice![Token: S],
                message_vec![&[E], &[E, Dh(Ee), Dh(Se), Dh(Es)]],
            ),
            K1K1 => (
                static_slice![Token: S],
                static_slice![Token: S],
                message_vec![&[E], &[E, Dh(Ee), Dh(Es)], &[Dh(Se)]],
            ),
            K1X => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S, Dh(Es)], &[Dh(Se)]],
            ),
            KX1 => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), Dh(Se), S], &[Dh(Es)]],
            ),
            K1X1 => (
                static_slice![Token: S],
                static_slice![Token: ],
                message_vec![&[E], &[E, Dh(Ee), S], &[Dh(Se), Dh(Es)]],
            ),
            I1N => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee)], &[Dh(Se)]],
            ),
            I1K => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, Dh(Es), S], &[E, Dh(Ee)], &[Dh(Se)]],
            ),
            IK1 => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, S], &[E, Dh(Ee), Dh(Se), Dh(Es)]],
            ),
            I1K1 => (
                static_slice![Token: ],
                static_slice![Token: S],
                message_vec![&[E, S], &[E, Dh(Ee), Dh(Es)], &[Dh(Se)]],
            ),
            I1X => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee), S, Dh(Es)], &[Dh(Se)]],
            ),
            IX1 => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee), Dh(Se), S], &[Dh(Es)]],
            ),
            I1X1 => (
                static_slice![Token: ],
                static_slice![Token: ],
                message_vec![&[E, S], &[E, Dh(Ee), S], &[Dh(Se), Dh(Es)]],
            ),
        }.into();

        // A psk modifier after "mlkem" is not allowed. The rule "adds an r after any psk" only
        // works if the psk tokens are already present when "mlkem" is applied: "NNmlkem+psk0"
        // would produce a pattern with no "r", which reuses a PSK-derived key. Nothing else may
        // follow "mlkem" either, so it is always last.
        #[cfg(feature = "mlkem")]
        if handshake.is_mlkem()
            && handshake.modifiers.list.last() != Some(&HandshakeModifier::Mlkem)
        {
            return Err(PatternProblem::MlkemModifierNotLast.into());
        }

        for modifier in &handshake.modifiers.list {
            match modifier {
                HandshakeModifier::Psk(n) => apply_psk_modifier(&mut patterns, *n)?,
                #[cfg(feature = "mlkem")]
                HandshakeModifier::Noss => apply_noss_modifier(handshake, &mut patterns)?,
                #[cfg(feature = "mlkem")]
                HandshakeModifier::Mlkem => apply_mlkem_modifier(&mut patterns)?,
                HandshakeModifier::Fallback => {
                    return Err(PatternProblem::UnsupportedModifier.into());
                },
            }
        }

        Ok(HandshakeTokens {
            premsg_pattern_i: patterns.0,
            premsg_pattern_r: patterns.1,
            msg_patterns: patterns.2,
        })
    }
}

/// Given our PSK modifier, we inject the token at the appropriate place.
fn apply_psk_modifier(patterns: &mut Patterns, n: u8) -> Result<(), Error> {
    let tokens = patterns
        .2
        .get_mut(usize::from(n).saturating_sub(1))
        .ok_or(Error::Pattern(PatternProblem::InvalidPsk))?;
    if n == 0 {
        tokens.insert(0, Token::Psk(n));
    } else {
        tokens.push(Token::Psk(n));
    }
    Ok(())
}

/// The "noss" modifier removes the `ss` token from a pattern.
///
/// `NoiseMLKEM.md` uses "noss" in two pattern names (`KKnoss` and `IKnoss`) without defining it.
/// This is "remove every `ss` token", and only for the interactive patterns that have one, which
/// are those two. `Knoss` and `Xnoss` are rejected.
#[cfg(feature = "mlkem")]
fn apply_noss_modifier(handshake: &HandshakeChoice, patterns: &mut Patterns) -> Result<(), Error> {
    if handshake.pattern.is_oneway() || !patterns.has_ss() {
        return Err(PatternProblem::NossUnsupportedPattern.into());
    }
    for msg in &mut patterns.2 {
        msg.retain(|token| *token != Dh(Ss));
    }
    Ok(())
}

/// The "mlkem" modifier, following the rules of `NoiseMLKEM.md` in the order it lists them.
#[cfg(feature = "mlkem")]
fn apply_mlkem_modifier(patterns: &mut Patterns) -> Result<(), Error> {
    if patterns.has_ss() {
        return Err(PatternProblem::MlkemUnsupportedPattern.into());
    }
    // "Disallows any patterns where an initiator message has se or a responder message has es".
    //
    // A KEM ciphertext can only be sent by the party that does not own the key. `ee` is checked
    // too: every Noise pattern has it in a responder message, so the draft does not mention it,
    // but an initiator `ee` would have nothing to encapsulate to.
    let msgs = &mut patterns.2;
    for (i, msg) in msgs.iter().enumerate() {
        let from_initiator = i % 2 == 0;
        let disallowed = |token: &Token| match *token {
            Dh(Se | Ee) => from_initiator,
            Dh(Es) => !from_initiator,
            _ => false,
        };
        if msg.iter().any(disallowed) {
            return Err(PatternProblem::MlkemUnsupportedPattern.into());
        }
    }

    // "Removes any e token not followed by ee in a later message".
    for i in 0..msgs.len() {
        let encapsulated_to = msgs[i + 1..].iter().any(|msg| msg.contains(&Dh(Ee)));
        if !encapsulated_to {
            msgs[i].retain(|token| *token != E);
        }
    }

    // "Replaces es and se with skem" and "Replaces ee with ekem".
    for token in msgs.iter_mut().flatten() {
        match *token {
            Dh(Es | Se) => *token = Skem,
            Dh(Ee) => *token = Ekem,
            _ => {},
        }
    }

    // "Adds an r after any psk", in every message. The party that sends the psk token's message
    // sends the nonce. With two psk tokens in one message (psk0+psk1) that is two nonces where
    // one would do, but it is what the draft says.
    for msg in msgs.iter_mut() {
        let mut i = 0;
        while i < msg.len() {
            if matches!(msg[i], Psk(_)) {
                msg.insert(i + 1, R);
                i += 1;
            }
            i += 1;
        }
    }

    Ok(())
}
