pub const PSKLEN: usize = 32;
pub const CIPHERKEYLEN: usize = 32;
/// The length in bytes of the authentication tag appended to every encrypted payload.
///
/// The largest payload that fits in a single transport message is therefore
/// `MAXMSGLEN - TAGLEN` bytes.
pub const TAGLEN: usize = 16;

pub const MAXHASHLEN: usize = 64;
pub const MAXBLOCKLEN: usize = 128;
/// The maximum length in bytes of a Noise message, including any public keys and
/// authentication tags it carries.
pub const MAXMSGLEN: usize = 65535;

// P-521 x-coordinate-only public keys (and DH outputs) are 66 bytes long,
// larger than the `MAXDHLEN` in the official Noise spec
#[cfg(feature = "p521")]
pub const MAXDHLEN: usize = 66;
// P-256 uncompressed SEC-1 encodings are 65 bytes long, larger
// than the `MAXDHLEN` in the official Noise spec.
#[cfg(all(feature = "p256", not(feature = "p521")))]
pub const MAXDHLEN: usize = 65;
// Curve448 keys are the largest in the official Noise spec.
#[cfg(not(any(feature = "p256", feature = "p521")))]
pub const MAXDHLEN: usize = 56;
