//! Tracing utilities for linkable ring signatures.

use crate::link::LinkTracker;
use crate::sign::RingSignature;

/// Trace a signature to detect double-signing.
pub struct TraceResult {
    /// The key image of the signature.
    pub key_image: u64,
    /// Whether this signer has been seen before.
    pub is_repeat: bool,
    /// Number of previous signatures from this signer.
    pub signature_count: usize,
}

/// Trace a signature against a tracker.
pub fn trace_signature(tracker: &mut LinkTracker, sig: &RingSignature, message: &[u8]) -> TraceResult {
    let key_image = sig.key_image;
    let count = tracker.messages_for(key_image).len();
    let is_repeat = tracker.record(sig, message);

    TraceResult {
        key_image,
        is_repeat,
        signature_count: if is_repeat { count + 1 } else { 1 },
    }
}

/// Batch trace multiple signatures.
pub fn batch_trace(sigs_and_msgs: &[(RingSignature, Vec<u8>)]) -> Vec<TraceResult> {
    let mut tracker = LinkTracker::new();
    let mut results = Vec::new();

    for (sig, msg) in sigs_and_msgs {
        let result = trace_signature(&mut tracker, sig, msg);
        results.push(TraceResult {
            key_image: result.key_image,
            is_repeat: result.is_repeat,
            signature_count: result.signature_count,
        });
    }

    results
}

/// Check if any signatures in a batch are linked (from the same signer).
pub fn detect_double_signing(signatures: &[RingSignature]) -> Vec<Vec<usize>> {
    let mut groups: Vec<(u64, Vec<usize>)> = Vec::new();

    for (i, sig) in signatures.iter().enumerate() {
        let mut found = false;
        for (ki, indices) in &mut groups {
            if *ki == sig.key_image {
                indices.push(i);
                found = true;
                break;
            }
        }
        if !found {
            groups.push((sig.key_image, vec![i]));
        }
    }

    groups.into_iter().filter(|(_, v)| v.len() > 1).map(|(_, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::Ring;
    use crate::sign::RingSigner;

    fn make_sig(size: usize, signer: usize, msg: &[u8]) -> RingSignature {
        let keypairs: Vec<(u64, (u64, u64))> = (0..size as u64)
            .map(|i| Ring::generate_keypair(i))
            .collect();
        let pks: Vec<(u64, u64)> = keypairs.iter().map(|(_, pk)| *pk).collect();
        let ring = Ring::new(&pks);
        let signer_obj = RingSigner::with_secret(ring, signer, keypairs[signer].0);
        signer_obj.sign(msg)
    }

    #[test]
    fn test_trace_first_signature() {
        let mut tracker = LinkTracker::new();
        let sig = make_sig(3, 0, b"hello");
        let result = trace_signature(&mut tracker, &sig, b"hello");
        assert!(!result.is_repeat);
        assert_eq!(result.signature_count, 1);
    }

    #[test]
    fn test_trace_repeat_signature() {
        let mut tracker = LinkTracker::new();
        let sig1 = make_sig(3, 0, b"msg1");
        let sig2 = make_sig(3, 0, b"msg2");
        trace_signature(&mut tracker, &sig1, b"msg1");
        let result = trace_signature(&mut tracker, &sig2, b"msg2");
        assert!(result.is_repeat);
    }

    #[test]
    fn test_detect_double_signing() {
        let sigs = vec![
            make_sig(3, 0, b"a"),
            make_sig(3, 1, b"b"),
            make_sig(3, 0, b"c"), // same signer as sig 0
        ];
        let groups = detect_double_signing(&sigs);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec![0, 2]);
    }

    #[test]
    fn test_detect_no_double_signing() {
        let sigs = vec![
            make_sig(3, 0, b"a"),
            make_sig(3, 1, b"b"),
            make_sig(3, 2, b"c"),
        ];
        let groups = detect_double_signing(&sigs);
        assert!(groups.is_empty());
    }
}
