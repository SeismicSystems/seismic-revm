use revm::{
    precompile::{
        u64_to_address, Precompile, PrecompileError, PrecompileId, PrecompileOutput,
        PrecompileResult,
    },
    primitives::B256,
};

use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme};

/* --------------------------------------------------------------------------
Precompile Wiring
-------------------------------------------------------------------------- */
/// Address of the post-quantum signature-verify precompile.
pub const PQ_SIG_VERIFY_ADDRESS: u64 = 107; // Hex address `0x6B`.

/// Returns the post-quantum signature-verify precompile with its address.
pub fn precompiles() -> impl Iterator<Item = Precompile> {
    [PQ_SIG_VERIFY].into_iter()
}

pub const PQ_SIG_VERIFY: Precompile = Precompile::new(
    PrecompileId::Custom(std::borrow::Cow::Borrowed("PQ_SIG_VERIFY")),
    u64_to_address(PQ_SIG_VERIFY_ADDRESS),
    pq_sig_verify,
);

/// Flat cost of one verification: four times ecrecover, to cover a verification that is a few
/// times slower plus hashing the public key and signature. Provisional pending benchmarks.
pub const PQ_SIG_VERIFY_GAS: u64 = 12_000;

const DIGEST_LEN: usize = 32;

/// Exact input length: `public_key ‖ signature ‖ digest`.
pub const PQ_SIG_VERIFY_INPUT_LEN: usize =
    TxSignatureScheme::PUBLIC_KEY_LEN + TxSignatureScheme::SIGNATURE_LEN + DIGEST_LEN;

/* --------------------------------------------------------------------------
Precompile Logic
-------------------------------------------------------------------------- */
/// Verifies a signature made with the scheme that signs transactions.
///
/// Input is `public_key ‖ signature ‖ 32-byte message digest`. Output is a 32-byte word: 1 if
/// the signature is valid for the digest under the public key, 0 otherwise.
///
/// # Errors
///
/// - Returns `OutOfGas` if `gas_limit` is below [`PQ_SIG_VERIFY_GAS`].
/// - Returns `Invalid input length` if the input is not exactly
///   [`PQ_SIG_VERIFY_INPUT_LEN`] bytes.
pub fn pq_sig_verify(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if PQ_SIG_VERIFY_GAS > gas_limit {
        return Err(PrecompileError::OutOfGas);
    }

    if input.len() != PQ_SIG_VERIFY_INPUT_LEN {
        return Err(PrecompileError::Other("Invalid input length".to_string()));
    }
    let (public_key, rest) = input.split_at(TxSignatureScheme::PUBLIC_KEY_LEN);
    let (signature, digest) = rest.split_at(TxSignatureScheme::SIGNATURE_LEN);

    let valid = TxSignatureScheme::verify(public_key, digest, signature);

    Ok(PrecompileOutput::new(
        PQ_SIG_VERIFY_GAS,
        B256::with_last_byte(valid as u8).into(),
    ))
}

#[cfg(test)]
mod tests {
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
        let signing_key = TxSignatureScheme::signing_key_from_seed(&[seed; 32]);
        (
            TxSignatureScheme::public_key(&signing_key),
            TxSignatureScheme::sign(&signing_key, digest.as_slice()),
        )
    }

    fn input(public_key: &[u8], signature: &[u8], digest: B256) -> Bytes {
        [public_key, signature, digest.as_slice()].concat().into()
    }

    fn verify(input: &Bytes) -> B256 {
        let output = pq_sig_verify(input, PQ_SIG_VERIFY_GAS).unwrap();
        assert_eq!(output.gas_used, PQ_SIG_VERIFY_GAS);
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
            assert_eq!(
                pq_sig_verify(&input, PQ_SIG_VERIFY_GAS).err(),
                Some(PrecompileError::Other("Invalid input length".to_string()))
            );
        }
    }

    #[test]
    fn test_out_of_gas() {
        let (public_key, signature) = public_key_and_signature(1, digest());
        let input = input(&public_key, &signature, digest());
        assert_eq!(
            pq_sig_verify(&input, PQ_SIG_VERIFY_GAS - 1).err(),
            Some(PrecompileError::OutOfGas)
        );
        // Gas is checked before the input is.
        assert_eq!(
            pq_sig_verify(&Bytes::new(), PQ_SIG_VERIFY_GAS - 1).err(),
            Some(PrecompileError::OutOfGas)
        );
    }
}
