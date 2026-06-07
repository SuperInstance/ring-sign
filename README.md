# ring-sign

A pure-Rust implementation of ring signatures with no external dependencies.

## Features

- **Ring Formation** — Create anonymity rings from public keys
- **Spontaneous Signatures** — Sign without coordination or group manager
- **Verification** — Verify ring signatures against the ring
- **Linkable Variants** — Detect if the same signer signed twice (linkability)
- **Tracing** — Key-image based tracing for linkable ring signatures

## Usage

```rust
use ring_sign::ring::Ring;
use ring_sign::sign::RingSigner;

let keys: Vec<(u64, u64)> = (0..5).map(|i| Ring::generate_keypair(i)).collect();
let ring = Ring::new(&keys);
let signer = RingSigner::new(ring, 2); // signer is at index 2
let sig = signer.sign(b"message");
assert!(sig.verify(b"message", &ring));
```

## Test Coverage

16+ tests covering anonymity sets, signature verification, linkability, and spontaneous formation.

## License

MIT OR Apache-2.0
