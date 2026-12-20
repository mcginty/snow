# Snow

[![Crates.io](https://img.shields.io/crates/v/snow.svg)](https://crates.io/crates/snow)
[![Docs.rs](https://docs.rs/snow/badge.svg)](https://docs.rs/snow)
[![dependency status](https://deps.rs/repo/github/mcginty/snow/status.svg)](https://deps.rs/repo/github/mcginty/snow)

![very official snow logo](./docs/snow.jpg)

An implementation of Trevor Perrin's [Noise Protocol](https://noiseprotocol.org/) that
is designed to be Hard To Fuck Up™.

## What's it look like?

See `examples/simple.rs` for a more complete TCP client/server example.

```rust
let mut noise = snow::Builder::new("Noise_NN_25519_ChaChaPoly_BLAKE2s".parse()?)
                    .build_initiator()?;

let mut buf = [0u8; 65535];

// write first handshake message
noise.write_message(&[], &mut buf)?;

// receive response message
let incoming = receive_message_from_the_mysterious_ether();
noise.read_message(&incoming, &mut buf)?;

// complete handshake, and transition the state machine into transport mode
let mut noise = noise.into_transport_mode()?;
```

See the full documentation at [https://docs.rs/snow](https://docs.rs/snow).

## Specification

Snow is tracking against [Noise spec revision 34](https://noiseprotocol.org/noise_rev34.html),
the latest Noise Protocol version. All features are implemented with the exception of
[the `fallback` modifier](https://noiseprotocol.org/noise_rev34.html#the-fallback-modifier)
(PRs welcome).

### Post-quantum handshakes

With the `use-mlkem` feature, Snow also implements the draft
[`mlkem` modifier](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md), which
replaces a pattern's Diffie-Hellman agreements with ML-KEM encapsulations:

```rust
// ML-KEM-768 alone...
let params = "Noise_NNmlkem_MLKEM768_ChaChaPoly_SHA256".parse()?;
// ...or combined with X25519, so that both would have to be broken.
let params = "Noise_X1X1mlkem_MLKEM768+25519_ChaChaPoly_SHA256".parse()?;
```

The API is the same as for any other protocol. Keys are longer: `Builder::generate_keypair()`
returns a 64-byte ML-KEM seed as the private key (followed by the DH private key for a hybrid)
and the matching public key.

The modifier applies to 13 patterns: `N`, `NN`, `NK`, `NX1`, `X1N`, `X1K`, `X1X1`, `KN`,
`KKnoss`, `KX1`, `IN`, `IKnoss` and `IX1`, each with any `psk` modifiers before it (for example
`NKpsk2+mlkem`). The draft is not final, so expect this to change with it.

## Crypto

Cryptographic providers are swappable through `Builder::with_resolver()`, but by default
it chooses select, artisanal pure-Rust implementations (see `Cargo.toml` for a quick
overview).

## Security

Snow has received one [security audit by Trail of Bits](https://github.com/trailofbits/publications/blob/bf5f47b1b4a53560e36b81655142329751230883/reviews/2024-03-agilebits-snow-securityreview.pdf), finding only a few minor issues.

These findings and any other future advisories may be found [on Snow's GitHub Security index](https://github.com/mcginty/snow/security).

### Other Providers

#### ring

[ring](https://github.com/briansmith/ring) is a crypto library based off of BoringSSL
and is significantly faster than most of the pure-Rust implementations.

If you enable the `ring-resolver` feature, Snow will include a `resolvers::ring` module
as well as a `RingAcceleratedResolver` available to be used with
`Builder::with_resolver()`.

If you enable the `ring-accelerated` feature, Snow will default to choosing `ring`'s
crypto implementations when available.

### Resolver primitives supported

|                                        |      default       |        ring        |
| -------------------------------------: | :----------------: | :----------------: |
|                                 CSPRNG | :heavy_check_mark: | :heavy_check_mark: |
|                                  25519 | :heavy_check_mark: | :heavy_check_mark: |
|                                    448 |                    |                    |
|       P-256<sup>:checkered_flag:</sup> | :heavy_check_mark: |                    |
|       P-521<sup>:checkered_flag:</sup> | :heavy_check_mark: |                    |
|   MLKEM768<sup>:checkered_flag:</sup>  | :heavy_check_mark: |                    |
|  MLKEM1024<sup>:checkered_flag:</sup>  | :heavy_check_mark: |                    |
|                                 AESGCM | :heavy_check_mark: | :heavy_check_mark: |
|                             ChaChaPoly | :heavy_check_mark: | :heavy_check_mark: |
| XChaChaPoly<sup>:checkered_flag:</sup> | :heavy_check_mark: |                    |
|                                 SHA256 | :heavy_check_mark: | :heavy_check_mark: |
|                                 SHA512 | :heavy_check_mark: | :heavy_check_mark: |
|                                BLAKE2s | :heavy_check_mark: |                    |
|                                BLAKE2b | :heavy_check_mark: |                    |
|      BLAKE3<sup>:checkered_flag:</sup> | :heavy_check_mark: |                    |

> [!Note]
> :checkered_flag: P-256, P-521, XChaChaPoly, BLAKE3 and ML-KEM are not in the official specification of Noise, and thus need to be enabled
> via the feature flags `use-p256`, `use-p521`, `use-xchacha20poly1305`, `use-blake3` and `use-mlkem`, respectively.

## `no_std` support and feature selection

Snow can be used in `no_std` environments if `alloc` is provided.

By default, Snow uses the standard library, default crypto resolver and a selected collection
of crypto primitives. To use Snow in `no_std` environments or make other kinds of customized
setups, use Snow with `default-features = false`. This way you will individually select
the components you wish to use. `default-resolver` is the only built-in resolver that
currently supports `no_std`.

To use a custom setup with `default-resolver`, enable your desired selection of cryptographic primitives:

|             | Primitive                              | Feature flag            |
| ----------: | :------------------------------------- | :---------------------- |
|     **DHs** | Curve25519                             | `use-curve25519`        |
|             | P-256<sup>:checkered_flag:</sup>       | `use-p256`              |
|             | P-521<sup>:checkered_flag:</sup>       | `use-p521`              |
|    **KEMs** | ML-KEM-768<sup>:checkered_flag:</sup>  | `use-mlkem`             |
|             | ML-KEM-1024<sup>:checkered_flag:</sup> | `use-mlkem`             |
| **Ciphers** | AES-GCM                                | `use-aes-gcm`           |
|             | ChaChaPoly                             | `use-chacha20poly1305`  |
|             | XChaChaPoly<sup>:checkered_flag:</sup> | `use-xchacha20poly1305` |
|  **Hashes** | SHA-256                                | `use-sha2`              |
|             | SHA-512                                | `use-sha2`              |
|             | BLAKE2s                                | `use-blake2`            |
|             | BLAKE2b                                | `use-blake2`            |
|             | BLAKE3<sup>:checkered_flag:</sup>      | `use-blake3`            |

> [!Note]
> :checkered_flag: P-256, P-521, XChaChaPoly, BLAKE3 and ML-KEM are not in the official specification of Noise, but they are supported
> by Snow.

### Example configurations

**Curve25519 + AES-GCM + SHA-2** with standard library features.

```toml
default-features = false
features = [
    "use-curve25519",
    "use-aes-gcm",
    "use-sha2",
    "std",
]
```

**Curve25519 + ChaChaPoly + BLAKE2** without standard library.

```toml
default-features = false
features = [
    "use-curve25519",
    "use-chacha20poly1305",
    "use-blake2",
]
```

### `getrandom` support

Most crypto implementations supported by `default-resolver` will require
[`getrandom`](https://crates.io/crates/getrandom).

If your target platform is not directly supported
you might have to provide a custom implementation in your crate root.
Check out their [documentation](https://docs.rs/getrandom/0.2.15/getrandom/macro.register_custom_getrandom.html) for details.

## License

`snow` is offered with a dual choice-of-license between:

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
- [MIT license](https://opensource.org/license/mit/)

where you may choose either of these licenses to follow for this work.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
