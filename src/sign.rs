//! Ring signature creation.

use crate::hash::{hash_to_scalar, mod_mul_exp, mod_pow, key_image, GENERATOR};
use crate::ring::Ring;

/// A ring signature.
#[derive(Clone, Debug)]
pub struct RingSignature {
    /// The key image (for linkability).
    pub key_image: u64,
    /// Challenge values for each ring member (forms a cycle).
    pub challenges: Vec<u64>,
    /// Response values for each ring member.
    pub responses: Vec<u64>,
}

/// A ring signer that knows the secret key for one member.
pub struct RingSigner {
    ring: Ring,
    signer_index: usize,
    secret_key: u64,
}

impl RingSigner {
    /// Create a signer with an explicit secret key.
    pub fn with_secret(ring: Ring, signer_index: usize, secret_key: u64) -> Self {
        assert!(signer_index < ring.size(), "Signer index out of range");
        Self { ring, signer_index, secret_key }
    }

    /// Sign a message using a proper ring signature construction.
    pub fn sign(&self, message: &[u8]) -> RingSignature {
        let n = self.ring.size();
        let pi = self.signer_index;

        let ki = key_image(self.secret_key);

        let mut alpha_input = Vec::new();
        alpha_input.extend_from_slice(message);
        alpha_input.extend_from_slice(&self.secret_key.to_le_bytes());
        alpha_input.extend_from_slice(&ki.to_le_bytes());
        let alpha = hash_to_scalar(&alpha_input);

        let mut challenges = vec![0u64; n];
        let mut responses = vec![0u64; n];

        let g_alpha = mod_pow(GENERATOR, alpha);
        challenges[(pi + 1) % n] = compute_challenge(message, &self.ring, &g_alpha, &ki);

        for step in 1..n {
            let i = (pi + step) % n;
            let mut s_input = Vec::new();
            s_input.extend_from_slice(message);
            s_input.extend_from_slice(&(i as u64).to_le_bytes());
            s_input.extend_from_slice(&challenges[i].to_le_bytes());
            responses[i] = hash_to_scalar(&s_input);

            let lhs = crate::hash::mod_mul(
                mod_pow(GENERATOR, responses[i]),
                mod_pow(self.ring.key(i).1, challenges[i]),
            );
            let next_i = (i + 1) % n;
            challenges[next_i] = compute_challenge(message, &self.ring, &lhs, &ki);
        }

        // Close the ring: s_pi = alpha - x_pi * c_pi mod (p-1)
        let x_c = mod_mul_exp(self.secret_key, challenges[pi]);
        responses[pi] = crate::hash::mod_sub_exp(alpha, x_c);

        RingSignature {
            key_image: ki,
            challenges,
            responses,
        }
    }
}

fn compute_challenge(message: &[u8], ring: &Ring, value: &u64, key_image: &u64) -> u64 {
    let mut input = Vec::new();
    input.extend_from_slice(message);
    input.extend_from_slice(&ring.ring_hash().to_le_bytes());
    input.extend_from_slice(&value.to_le_bytes());
    input.extend_from_slice(&key_image.to_le_bytes());
    hash_to_scalar(&input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::Ring;

    fn make_ring(size: usize) -> (Vec<(u64, (u64, u64))>, Ring) {
        let keypairs: Vec<(u64, (u64, u64))> = (0..size as u64)
            .map(|i| Ring::generate_keypair(i))
            .collect();
        let pks: Vec<(u64, u64)> = keypairs.iter().map(|(_, pk)| *pk).collect();
        let ring = Ring::new(&pks);
        (keypairs, ring)
    }

    #[test]
    fn test_sign_produces_signature() {
        let (keypairs, ring) = make_ring(5);
        let signer = RingSigner::with_secret(ring.clone(), 2, keypairs[2].0);
        let sig = signer.sign(b"hello");
        assert_eq!(sig.responses.len(), 5);
        assert_eq!(sig.challenges.len(), 5);
    }

    #[test]
    fn test_sign_different_messages() {
        let (keypairs, ring) = make_ring(3);
        let signer = RingSigner::with_secret(ring.clone(), 0, keypairs[0].0);
        let sig1 = signer.sign(b"message 1");
        let sig2 = signer.sign(b"message 2");
        assert_ne!(sig1.challenges, sig2.challenges);
    }

    #[test]
    fn test_any_member_can_sign() {
        let (keypairs, ring) = make_ring(4);
        for i in 0..4 {
            let signer = RingSigner::with_secret(ring.clone(), i, keypairs[i].0);
            let sig = signer.sign(b"test");
            assert_eq!(sig.responses.len(), 4);
        }
    }
}
