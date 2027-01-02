#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use super::*;
use revm::primitives::{keccak256, Bytes};

const VALID: B256 = B256::with_last_byte(1);
const INVALID: B256 = B256::ZERO;

fn digest() -> B256 {
    keccak256("1234567890abcdef1234567890abcdef")
}

fn public_key_and_signature(seed: u8, digest: B256) -> (Vec<u8>, Vec<u8>) {
    let signing_key = MlDsa65::signing_key_from_seed(&[seed; 32]).unwrap();
    (
        MlDsa65::public_key(&signing_key),
        MlDsa65::sign(&signing_key, digest.as_slice()).unwrap(),
    )
}

fn input(public_key: &[u8], signature: &[u8], digest: B256) -> Bytes {
    [public_key, signature, digest.as_slice()].concat().into()
}

fn verify(input: &Bytes) -> B256 {
    let output = ml_dsa_65_verify(input, ML_DSA_65_VERIFY_GAS).unwrap();
    assert_eq!(output.gas_used, ML_DSA_65_VERIFY_GAS);
    B256::from_slice(&output.bytes)
}

#[test]
fn test_valid_signature() {
    let (public_key, signature) = public_key_and_signature(1, digest());
    assert_eq!(verify(&input(&public_key, &signature, digest())), VALID);
}

#[test]
fn test_bit_flipped_signature() {
    let (public_key, mut signature) = public_key_and_signature(1, digest());
    signature[0] ^= 1;
    assert_eq!(verify(&input(&public_key, &signature, digest())), INVALID);
}

#[test]
fn test_wrong_public_key() {
    let (_, signature) = public_key_and_signature(1, digest());
    let (other_public_key, _) = public_key_and_signature(2, digest());
    assert_eq!(
        verify(&input(&other_public_key, &signature, digest())),
        INVALID
    );
}

#[test]
fn test_wrong_message() {
    let (public_key, signature) = public_key_and_signature(1, digest());
    let other_digest = keccak256("another message");
    assert_eq!(
        verify(&input(&public_key, &signature, other_digest)),
        INVALID
    );
}

#[test]
fn test_invalid_input_length() {
    let (public_key, signature) = public_key_and_signature(1, digest());
    let valid = input(&public_key, &signature, digest());
    let too_long = Bytes::from([valid.as_ref(), &[0u8]].concat());

    for input in [
        Bytes::new(),
        valid.slice(..valid.len() - 1),
        valid.slice(1..),
        too_long,
    ] {
        assert_eq!(verify(&input), INVALID);
    }
}

#[test]
fn test_out_of_gas() {
    let (public_key, signature) = public_key_and_signature(1, digest());
    let input = input(&public_key, &signature, digest());
    assert_eq!(
        ml_dsa_65_verify(&input, ML_DSA_65_VERIFY_GAS - 1).err(),
        Some(PrecompileError::OutOfGas)
    );
    // Gas is checked before the input is.
    assert_eq!(
        ml_dsa_65_verify(&Bytes::new(), ML_DSA_65_VERIFY_GAS - 1).err(),
        Some(PrecompileError::OutOfGas)
    );
}
