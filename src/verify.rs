//! Ring signature verification.

use crate::hash::{hash_to_scalar, mod_mul, mod_pow, GENERATOR};
use crate::ring::Ring;
use crate::sign::RingSignature;

/// Verify a ring signature against a ring and message.
///
/// Checks that the ring of challenges closes properly:
/// For each i, c_{i+1} = H(msg, ring, g^s_i * y_i^c_i, ki)
pub fn verify(message: &[u8], signature: &RingSignature, ring: &Ring) -> bool {
    let n = ring.size();

    if signature.responses.len() != n || signature.challenges.len() != n {
        return false;
    }
    if signature.key_image == 0 {
        return false;
    }

    // Verify the ring equation for each position
    for i in 0..n {
        let s_i = signature.responses[i];
        let c_i = signature.challenges[i];
        let y_i = ring.key(i).1;

        // Compute L_i = g^s_i * y_i^c_i
        let lhs = mod_mul(mod_pow(GENERATOR, s_i), mod_pow(y_i, c_i));

        // Compute expected c_{i+1}
        let mut input = Vec::new();
        input.extend_from_slice(message);
        input.extend_from_slice(&ring.ring_hash().to_le_bytes());
        input.extend_from_slice(&lhs.to_le_bytes());
        input.extend_from_slice(&signature.key_image.to_le_bytes());
        let expected_c_next = hash_to_scalar(&input);

        let next_idx = (i + 1) % n;
        if signature.challenges[next_idx] != expected_c_next {
            return false;
        }
    }

    true
}

/// Verify a simplified ring signature (basic sanity checks + full verification).
pub fn verify_simple(message: &[u8], signature: &RingSignature, ring: &Ring) -> bool {
    verify(message, signature, ring)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::Ring;
    use crate::sign::RingSigner;

    fn make_ring_and_sign(size: usize, signer_idx: usize, msg: &[u8]) -> (Ring, RingSignature) {
        let keypairs: Vec<(u64, (u64, u64))> = (0..size as u64)
            .map(|i| Ring::generate_keypair(i))
            .collect();
        let pks: Vec<(u64, u64)> = keypairs.iter().map(|(_, pk)| *pk).collect();
        let ring = Ring::new(&pks);
        let signer = RingSigner::with_secret(ring.clone(), signer_idx, keypairs[signer_idx].0);
        let sig = signer.sign(msg);
        (ring, sig)
    }

    #[test]
    fn test_verify_valid_signature() {
        let (ring, sig) = make_ring_and_sign(5, 2, b"hello world");
        assert!(verify(b"hello world", &sig, &ring));
    }

    #[test]
    fn test_verify_wrong_message() {
        let (ring, sig) = make_ring_and_sign(5, 2, b"hello world");
        assert!(!verify(b"wrong message", &sig, &ring));
    }

    #[test]
    fn test_verify_wrong_ring() {
        let (_ring1, sig) = make_ring_and_sign(5, 2, b"hello");
        let keypairs2: Vec<(u64, (u64, u64))> = (100..105).map(|i| Ring::generate_keypair(i)).collect();
        let pks2: Vec<(u64, u64)> = keypairs2.iter().map(|(_, pk)| *pk).collect();
        let ring2 = Ring::new(&pks2);
        assert!(!verify(b"hello", &sig, &ring2));
    }

    #[test]
    fn test_verify_tampered_response() {
        let (ring, mut sig) = make_ring_and_sign(5, 2, b"hello");
        sig.responses[0] ^= 0xFF;
        assert!(!verify(b"hello", &sig, &ring));
    }

    #[test]
    fn test_verify_various_sizes() {
        for size in [3, 5, 7, 10] {
            let (ring, sig) = make_ring_and_sign(size, 0, b"test");
            assert!(verify(b"test", &sig, &ring), "Failed for ring size {size}");
        }
    }

    #[test]
    fn test_verify_any_signer() {
        for signer in 0..5 {
            let (ring, sig) = make_ring_and_sign(5, signer, b"test message");
            assert!(verify(b"test message", &sig, &ring), "Failed for signer {signer}");
        }
    }
}
