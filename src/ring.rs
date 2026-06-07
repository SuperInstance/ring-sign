//! Ring formation and management.

use crate::hash::{public_key, GENERATOR, PRIME};

/// A public key pair (base point, public key value).
pub type PublicKey = (u64, u64);

/// An anonymity ring of public keys.
#[derive(Clone, Debug)]
pub struct Ring {
    /// Public keys in the ring.
    public_keys: Vec<PublicKey>,
}

impl Ring {
    /// Create a new ring from public key pairs.
    pub fn new(keys: &[PublicKey]) -> Self {
        Self {
            public_keys: keys.to_vec(),
        }
    }

    /// Generate a keypair from a seed.
    /// Returns (secret_key, public_key) as (secret, (generator, g^secret)).
    pub fn generate_keypair(seed: u64) -> (u64, PublicKey) {
        // Derive secret from seed
        let secret = (seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1)) % (PRIME - 1) + 1;
        let pk = public_key(secret);
        (secret, (GENERATOR, pk))
    }

    /// Get the number of members in the ring.
    pub fn size(&self) -> usize {
        self.public_keys.len()
    }

    /// Get a reference to the public keys.
    pub fn public_keys(&self) -> &[PublicKey] {
        &self.public_keys
    }

    /// Get a specific public key.
    pub fn key(&self, index: usize) -> &PublicKey {
        &self.public_keys[index]
    }

    /// Form a ring spontaneously from public keys (no coordination needed).
    /// This is the key property of ring signatures: anyone can form a ring
    /// from publicly available public keys.
    pub fn spontaneous(keys: &[PublicKey]) -> Self {
        Self::new(keys)
    }

    /// Compute a shared ring hash (hash of all public keys).
    pub fn ring_hash(&self) -> u64 {
        let mut values = Vec::new();
        for &(g, y) in &self.public_keys {
            values.push(g);
            values.push(y);
        }
        crate::hash::hash_values(&values)
    }

    /// Compute the "collective public key" used in some ring signature schemes.
    /// This is the product of all g^yi values.
    pub fn collective_key(&self) -> u64 {
        let mut product = 1u64;
        for &(_, y) in &self.public_keys {
            product = crate::hash::mod_mul(product, y);
        }
        product
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::mod_pow;

    #[test]
    fn test_ring_creation() {
        let keys: Vec<PublicKey> = (0..5).map(|i| Ring::generate_keypair(i).1).collect();
        let ring = Ring::new(&keys);
        assert_eq!(ring.size(), 5);
    }

    #[test]
    fn test_keypair_generation() {
        let (sk, pk) = Ring::generate_keypair(42);
        assert!(sk > 0);
        assert!(sk < PRIME);
        assert_eq!(pk.0, GENERATOR);
        assert_eq!(pk.1, mod_pow(GENERATOR, sk));
    }

    #[test]
    fn test_spontaneous_formation() {
        let keys: Vec<PublicKey> = (0..3).map(|i| Ring::generate_keypair(i).1).collect();
        let ring = Ring::spontaneous(&keys);
        assert_eq!(ring.size(), 3);
    }

    #[test]
    fn test_ring_hash_deterministic() {
        let keys: Vec<PublicKey> = (0..3).map(|i| Ring::generate_keypair(i).1).collect();
        let ring = Ring::new(&keys);
        assert_eq!(ring.ring_hash(), ring.ring_hash());
    }

    #[test]
    fn test_different_rings_different_hashes() {
        let keys1: Vec<PublicKey> = (0..3).map(|i| Ring::generate_keypair(i).1).collect();
        let keys2: Vec<PublicKey> = (3..6).map(|i| Ring::generate_keypair(i).1).collect();
        let ring1 = Ring::new(&keys1);
        let ring2 = Ring::new(&keys2);
        assert_ne!(ring1.ring_hash(), ring2.ring_hash());
    }
}
