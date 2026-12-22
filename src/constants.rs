pub const PSKLEN: usize = 32;
pub const CIPHERKEYLEN: usize = 32;
pub const TAGLEN: usize = 16;

pub const MAXHASHLEN: usize = 64;
pub const MAXBLOCKLEN: usize = 128;
pub const MAXMSGLEN: usize = 65535;

// P-521 x-coordinate-only public keys (and DH outputs) are 66 bytes long,
// larger than the largest in the official Noise spec.
#[cfg(feature = "p521")]
const MAXCURVELEN: usize = 66;
// P-256 uncompressed SEC-1 encodings are 65 bytes long, larger
// than the largest in the official Noise spec.
#[cfg(all(feature = "p256", not(feature = "p521")))]
const MAXCURVELEN: usize = 65;
// Curve448 keys are the largest in the official Noise spec.
#[cfg(not(any(feature = "p256", feature = "p521")))]
const MAXCURVELEN: usize = 56;

/// Largest public key or DH output.
#[cfg(not(feature = "mlkem"))]
pub const MAXDHLEN: usize = MAXCURVELEN;
// With the "mlkem" modifier the `e` and `s` tokens carry KEM public keys, which are stored in the
// same remote-key buffers as DH public keys.
#[cfg(feature = "mlkem")]
pub const MAXDHLEN: usize = MAXKEMPUBLEN;

// The limits below are those of ML-KEM-1024, with room for the DH half of a hybrid.
/// Largest public key for the "mlkem" modifier.
#[cfg(feature = "mlkem")]
pub const MAXKEMPUBLEN: usize = 1568 + MAXCURVELEN;
/// Largest ciphertext for the "mlkem" modifier. The DH half is a public key.
#[cfg(feature = "mlkem")]
pub const MAXKEMCTLEN: usize = 1568 + MAXCURVELEN;
/// Largest shared secret for the "mlkem" modifier.
#[cfg(feature = "mlkem")]
pub const MAXKEMSSLEN: usize = 32 + MAXCURVELEN;
/// Length of the random nonce sent by the `r` token.
#[cfg(feature = "mlkem")]
pub const NONCELEN: usize = 16;
