pub const PSKLEN: usize = 32;
pub const CIPHERKEYLEN: usize = 32;
pub const TAGLEN: usize = 16;

pub const MAXHASHLEN: usize = 64;
pub const MAXBLOCKLEN: usize = 128;
pub const MAXMSGLEN: usize = 65535;

const fn max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// `len` if a feature is enabled, otherwise 0.
const fn when(enabled: bool, len: usize) -> usize {
    if enabled { len } else { 0 }
}

/// Largest DH public key or output of any enabled curve.
pub const MAXDHLEN: usize = {
    // The largest in the official Noise spec.
    let curve448 = 56;
    // Uncompressed SEC-1 public keys.
    let p256 = when(cfg!(feature = "p256"), 65);
    // x-coordinate-only public keys, and DH outputs.
    let p521 = when(cfg!(feature = "p521"), 66);
    max(curve448, max(p256, p521))
};

/// Largest public key that a handshake can carry, which is the size of the remote key buffers.
/// With the "mlkem" modifier, the `e` and `s` tokens carry KEM public keys.
pub const MAXPUBLEN: usize = max(MAXDHLEN, when(cfg!(feature = "mlkem"), MAXKEMPUBLEN));

// The limits below are those of ML-KEM-1024, with room for the DH half of a hybrid.
/// Largest public key for the "mlkem" modifier.
pub const MAXKEMPUBLEN: usize = 1568 + MAXDHLEN;
/// Largest ciphertext for the "mlkem" modifier. The DH half is a public key.
#[cfg(feature = "mlkem")]
pub const MAXKEMCTLEN: usize = 1568 + MAXDHLEN;
/// Largest shared secret for the "mlkem" modifier.
#[cfg(feature = "mlkem")]
pub const MAXKEMSSLEN: usize = 32 + MAXDHLEN;
/// Length of the random nonce sent by the `r` token.
#[cfg(feature = "mlkem")]
pub const NONCELEN: usize = 16;
