//! ML-DSA-65 (FIPS 204) signature verification at `0x6B`.
//!
//! The precompile is bound to the concrete [`MlDsa65`] scheme, not to the
//! `seismic_crypto::pq::TxSignatureScheme` alias: contracts hard-code this address together with
//! its input layout, so neither may change when the scheme that signs transactions does. A
//! different scheme needs a different precompile address.

use revm::{
    precompile::{
        u64_to_address, Precompile, PrecompileError, PrecompileId, PrecompileOutput,
        PrecompileResult,
    },
    primitives::B256,
};

use seismic_crypto::pq::{MlDsa65, SignatureScheme};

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
    MlDsa65::PUBLIC_KEY_LEN + MlDsa65::SIGNATURE_LEN + DIGEST_LEN;

// `0x6B` is frozen to ML-DSA-65: a 1952-byte public key, a 3309-byte signature and a 32-byte
// digest. A different scheme needs a different precompile address, not a change here.
const _: () = assert!(PQ_SIG_VERIFY_INPUT_LEN == 1952 + 3309 + 32);

/* --------------------------------------------------------------------------
Precompile Logic
-------------------------------------------------------------------------- */
/// Verifies an ML-DSA-65 signature.
///
/// Input is `1952-byte public_key ‖ 3309-byte signature ‖ 32-byte message digest`. Output is a
/// 32-byte word: 1 if the signature is valid for the digest under the public key, 0 otherwise.
///
/// # Errors
///
/// - Returns `OutOfGas` if `gas_limit` is below [`PQ_SIG_VERIFY_GAS`].
///
/// Malformed inputs return a zero word for the same flat cost.
pub fn pq_sig_verify(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if PQ_SIG_VERIFY_GAS > gas_limit {
        return Err(PrecompileError::OutOfGas);
    }

    if input.len() != PQ_SIG_VERIFY_INPUT_LEN {
        return Ok(PrecompileOutput::new(PQ_SIG_VERIFY_GAS, B256::ZERO.into()));
    }
    let (public_key, rest) = input.split_at(MlDsa65::PUBLIC_KEY_LEN);
    let (signature, digest) = rest.split_at(MlDsa65::SIGNATURE_LEN);

    let valid = MlDsa65::verify(public_key, digest, signature);

    Ok(PrecompileOutput::new(
        PQ_SIG_VERIFY_GAS,
        B256::with_last_byte(valid as u8).into(),
    ))
}

#[cfg(test)]
mod tests;
