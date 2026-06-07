//! Hash function for ring signatures.

/// PRIME modulus for field arithmetic.
pub const PRIME: u64 = (1u64 << 61) - 1;

/// PRIME - 1 for exponent arithmetic.
pub const PRIME_MINUS_1: u64 = PRIME - 1;

/// Generator for the group.
pub const GENERATOR: u64 = 2;

/// Hash arbitrary data to a u64.
pub fn hash_to_u64(data: &[u8]) -> u64 {
    let mut state: u64 = 0x517cc1b727220a95;
    for &byte in data {
        state ^= byte as u64;
        state = state.wrapping_mul(0x5bd1e9955bd1e995);
        state ^= state.rotate_right(47);
    }
    state
}

/// Hash to a scalar in the range [1, PRIME-1].
pub fn hash_to_scalar(data: &[u8]) -> u64 {
    let h = hash_to_u64(data);
    (h % (PRIME_MINUS_1)) + 1
}

/// Hash multiple u64 values.
pub fn hash_values(values: &[u64]) -> u64 {
    let mut state: u64 = 0x1234567890abcdef;
    for &v in values {
        state ^= v;
        state = state.wrapping_mul(0x9e3779b97f4a7c15);
        state ^= state.rotate_right(31);
    }
    state
}

/// Modular multiplication mod PRIME (for field operations like g^x).
pub fn mod_mul(a: u64, b: u64) -> u64 {
    ((a as u128) * (b as u128) % (PRIME as u128)) as u64
}

/// Modular multiplication mod (PRIME-1) (for exponent operations).
pub fn mod_mul_exp(a: u64, b: u64) -> u64 {
    ((a as u128) * (b as u128) % (PRIME_MINUS_1 as u128)) as u64
}

/// Modular exponentiation (g^exp mod PRIME).
pub fn mod_pow(base: u64, exp: u64) -> u64 {
    if exp == 0 { return 1; }
    let mut result = 1u64;
    let mut b = base % PRIME;
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result = mod_mul(result, b);
        }
        b = mod_mul(b, b);
        e >>= 1;
    }
    result
}

/// Modular subtraction mod (PRIME-1) for exponent arithmetic.
pub fn mod_sub_exp(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        PRIME_MINUS_1 - ((b - a) % PRIME_MINUS_1)
    }
}

/// Compute a public key from a secret key: y = g^x mod p.
pub fn public_key(secret: u64) -> u64 {
    mod_pow(GENERATOR, secret)
}

/// Compute a key image: I = g^H(x) mod p.
pub fn key_image(secret: u64) -> u64 {
    let h = hash_to_scalar(&secret.to_le_bytes());
    mod_pow(GENERATOR, h)
}
