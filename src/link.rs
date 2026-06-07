//! Linkable ring signatures — detect double-signing by the same key.

use crate::sign::RingSignature;

/// Check if two signatures were produced by the same signer.
/// Linkability: same key image = same signer.
pub fn are_linked(sig1: &RingSignature, sig2: &RingSignature) -> bool {
    sig1.key_image == sig2.key_image
}

/// A linkable ring signature result.
#[derive(Debug)]
pub enum LinkResult {
    /// The signatures are linked (same signer).
    Linked,
    /// The signatures are not linked (different signers).
    Unlinked,
}

/// Determine if two signatures are linked.
pub fn check_link(sig1: &RingSignature, sig2: &RingSignature) -> LinkResult {
    if are_linked(sig1, sig2) {
        LinkResult::Linked
    } else {
        LinkResult::Unlinked
    }
}

/// A linkability tracker for monitoring double-signing across messages.
pub struct LinkTracker {
    /// Map from key image to list of messages signed.
    seen: Vec<(u64, Vec<Vec<u8>>)>,
}

impl Default for LinkTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkTracker {
    /// Create a new link tracker.
    pub fn new() -> Self {
        Self { seen: Vec::new() }
    }

    /// Record a signature. Returns true if this key image has been seen before.
    pub fn record(&mut self, sig: &RingSignature, message: &[u8]) -> bool {
        for (ki, msgs) in &mut self.seen {
            if *ki == sig.key_image {
                msgs.push(message.to_vec());
                return true; // double-signed!
            }
        }
        self.seen.push((sig.key_image, vec![message.to_vec()]));
        false
    }

    /// Check if a key image has been seen.
    pub fn is_known(&self, key_image: u64) -> bool {
        self.seen.iter().any(|(ki, _)| *ki == key_image)
    }

    /// Get messages signed by a particular key image.
    pub fn messages_for(&self, key_image: u64) -> &[Vec<u8>] {
        static EMPTY: &[Vec<u8>] = &[];
        self.seen
            .iter()
            .find(|(ki, _)| *ki == key_image)
            .map(|(_, msgs)| msgs.as_slice())
            .unwrap_or(EMPTY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::Ring;
    use crate::sign::RingSigner;

    fn make_sig(size: usize, signer: usize, msg: &[u8]) -> (Ring, RingSignature, u64) {
        let keypairs: Vec<(u64, (u64, u64))> = (0..size as u64)
            .map(|i| Ring::generate_keypair(i))
            .collect();
        let pks: Vec<(u64, u64)> = keypairs.iter().map(|(_, pk)| *pk).collect();
        let ring = Ring::new(&pks);
        let secret = keypairs[signer].0;
        let signer_obj = RingSigner::with_secret(ring.clone(), signer, secret);
        let sig = signer_obj.sign(msg);
        (ring, sig, secret)
    }

    #[test]
    fn test_linked_same_signer() {
        let (_, sig1, _) = make_sig(5, 2, b"msg1");
        let (_, sig2, _) = make_sig(5, 2, b"msg2");
        assert!(are_linked(&sig1, &sig2));
    }

    #[test]
    fn test_unlinked_different_signers() {
        let (_, sig1, _) = make_sig(5, 0, b"msg1");
        let (_, sig2, _) = make_sig(5, 1, b"msg2");
        // Different signers should have different key images
        assert!(!are_linked(&sig1, &sig2));
    }

    #[test]
    fn test_check_link_enum() {
        let (_, sig1, _) = make_sig(3, 0, b"a");
        let (_, sig2, _) = make_sig(3, 0, b"b");
        let (_, sig3, _) = make_sig(3, 1, b"c");

        assert!(matches!(check_link(&sig1, &sig2), LinkResult::Linked));
        assert!(matches!(check_link(&sig1, &sig3), LinkResult::Unlinked));
    }

    #[test]
    fn test_link_tracker() {
        let mut tracker = LinkTracker::new();
        let (_, sig1, _) = make_sig(4, 0, b"first");
        let (_, sig2, _) = make_sig(4, 0, b"second");

        assert!(!tracker.record(&sig1, b"first")); // first time
        assert!(tracker.record(&sig2, b"second")); // second time = linked
        assert!(tracker.is_known(sig1.key_image));
    }
}
