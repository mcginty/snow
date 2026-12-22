# ML-KEM reference vectors

`mlkem.json` contains 360 reference vectors covering all 13 ML-KEM handshake
patterns with ML-KEM-768 and ML-KEM-1024, alone or combined with P-384 or P-521.
Each combination covers no PSK and every single-PSK placement. Cipher and hash
selections rotate through the cases.

The fixture records the handshake inputs, expected handshake and transport
messages, and final handshake hash. Private keys are encoded as `d || z`,
followed for hybrids by the fixed-width big-endian DH scalar. Encapsulation
randomness is encoded as `m`, followed for hybrids by the fresh scalar.
Hybrid public keys and ciphertexts append the fixed-width big-endian DH
x-coordinate (48 bytes for P-384, 66 for P-521), as in RFC 6090.
`init_nonces` and `resp_nonces` list the 16-byte nonces sent by each peer,
in order. The sender adds one nonce immediately after each PSK token. All
private keys and randomness are for testing only.

Run `go test -tags=noise_test_vectors -run '^TestMLKEMVectors$' .` on Go 1.26
or later. Ordinary builds exclude the replay code.
