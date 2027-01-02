#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use super::*;
use crate::{DefaultSeismicContext, SeismicBuilder, SeismicTransaction};
use core::convert::Infallible;
use revm::{
    context::{result::EVMError, Context, TxEnv},
    context_interface::transaction::{Authorization, RecoveredAuthority, RecoveredAuthorization},
    database::InMemoryDB,
    handler::EthFrame,
    inspector::{InspectEvm, NoOpInspector},
    primitives::{address, eip4844::VERSIONED_HASH_VERSION_KZG, Bytes, TxKind, B256},
    state::AccountInfo,
    ExecuteEvm,
};
use rstest::rstest;
use std::vec;

#[test]
fn test_ml_dsa_65_signature_gas_constant() {
    assert_eq!(ML_DSA_65_SIGNATURE_GAS, 84_176);
    assert_eq!(TX_SIGNATURE_GAS, ML_DSA_65_SIGNATURE_GAS);
}

#[test]
fn test_validate_initial_tx_gas_ecdsa_zero_signature_gas() {
    let make_tx = |gas_limit, data: Bytes| {
        SeismicTransaction::new(TxEnv {
            gas_limit,
            data,
            ..Default::default()
        })
    };

    // Plain transfer: 21,000 initial and floor gas.
    let gas = validate_initial_tx_gas(make_tx(21_000, Bytes::new()), SpecId::PRAGUE).unwrap();
    assert_eq!((gas.initial_gas, gas.floor_gas), (21_000, 21_000));
    assert_eq!(
        validate_initial_tx_gas(make_tx(20_999, Bytes::new()), SpecId::PRAGUE).unwrap_err(),
        InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit: 20_999,
            initial_gas: 21_000,
        }
    );

    // 32 non-zero calldata bytes: initial = 21_000 + 32*16 = 21_512, floor = 21_000 + 32*40 = 22_280.
    let data = Bytes::from(vec![0xff; 32]);
    let gas = validate_initial_tx_gas(make_tx(22_280, data.clone()), SpecId::PRAGUE).unwrap();
    assert_eq!((gas.initial_gas, gas.floor_gas), (21_512, 22_280));
    assert_eq!(
        validate_initial_tx_gas(make_tx(22_279, data), SpecId::PRAGUE).unwrap_err(),
        InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: 22_280,
            gas_limit: 22_279,
        }
    );
}

#[test]
fn test_validate_initial_tx_gas_ml_dsa_65_signature_gas() {
    let make_tx = |gas_limit, data: Bytes| {
        SeismicTransaction::new(TxEnv {
            gas_limit,
            data,
            ..Default::default()
        })
        .with_signature_gas(ML_DSA_65_SIGNATURE_GAS)
    };

    // Plain transfer: 21,000 + 84,176 = 105,176 initial and floor gas.
    let expected_plain = 21_000 + ML_DSA_65_SIGNATURE_GAS;
    assert_eq!(expected_plain, 105_176);

    let gas =
        validate_initial_tx_gas(make_tx(expected_plain, Bytes::new()), SpecId::PRAGUE).unwrap();
    assert_eq!(
        (gas.initial_gas, gas.floor_gas),
        (expected_plain, expected_plain)
    );
    assert_eq!(
        validate_initial_tx_gas(make_tx(expected_plain - 1, Bytes::new()), SpecId::PRAGUE)
            .unwrap_err(),
        InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit: expected_plain - 1,
            initial_gas: expected_plain,
        }
    );

    // 32 non-zero calldata bytes: initial = 21_512 + 84_176, floor = 22_280 + 84_176.
    let data = Bytes::from(vec![0xff; 32]);
    let expected_initial = 21_512 + ML_DSA_65_SIGNATURE_GAS;
    let expected_floor = 22_280 + ML_DSA_65_SIGNATURE_GAS;

    let gas =
        validate_initial_tx_gas(make_tx(expected_floor, data.clone()), SpecId::PRAGUE).unwrap();
    assert_eq!(
        (gas.initial_gas, gas.floor_gas),
        (expected_initial, expected_floor)
    );
    assert_eq!(
        validate_initial_tx_gas(make_tx(expected_floor - 1, data.clone()), SpecId::PRAGUE)
            .unwrap_err(),
        InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: expected_floor,
            gas_limit: expected_floor - 1,
        }
    );

    // Helper accepting plain `impl Transaction` produces identical results.
    let plain_tx = TxEnv {
        gas_limit: expected_floor,
        data,
        ..Default::default()
    };
    let via_helper = validate_initial_tx_gas_with_signature_gas(
        plain_tx,
        SpecId::PRAGUE,
        ML_DSA_65_SIGNATURE_GAS,
    )
    .unwrap();
    assert_eq!(
        (via_helper.initial_gas, via_helper.floor_gas),
        (gas.initial_gas, gas.floor_gas)
    );
}

#[test]
fn test_handler_executes_per_tx_signature_gas() {
    let caller = address!("0x0000000000000000000000000000000000001234");
    let recipient = address!("0x0000000000000000000000000000000000005678");

    let run_transfer = |signature_gas: u64, gas_limit: u64, data: Bytes| {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            caller,
            AccountInfo {
                balance: U256::from(10_000_000u64),
                ..Default::default()
            },
        );
        let mut evm = Context::seismic_with_random_rng_key()
            .with_db(db)
            .build_seismic_evm();
        // EIP-1559: a post-quantum signature is not admissible on a legacy transaction.
        let tx = SeismicTransaction::new(TxEnv {
            tx_type: TransactionType::Eip1559 as u8,
            caller,
            kind: TxKind::Call(recipient),
            gas_limit,
            gas_price: 1,
            data,
            ..Default::default()
        })
        .with_signature_gas(signature_gas);
        evm.transact_one(tx)
    };

    // ECDSA plain transfer: 21,000 gas succeeds, 20,999 rejected.
    let res = run_transfer(0, 21_000, Bytes::new()).unwrap();
    assert!(res.is_success());
    assert_eq!(res.gas_used(), 21_000);
    assert_eq!(
        run_transfer(0, 20_999, Bytes::new()).unwrap_err(),
        EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit: 20_999,
            initial_gas: 21_000,
        })
    );

    // ML-DSA-65 plain transfer: 105,176 gas succeeds, 105,175 rejected.
    let expected_pq = 21_000 + ML_DSA_65_SIGNATURE_GAS;
    let res = run_transfer(ML_DSA_65_SIGNATURE_GAS, expected_pq, Bytes::new()).unwrap();
    assert!(res.is_success());
    assert_eq!(res.gas_used(), expected_pq);
    assert_eq!(
        run_transfer(ML_DSA_65_SIGNATURE_GAS, expected_pq - 1, Bytes::new()).unwrap_err(),
        EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit: expected_pq - 1,
            initial_gas: expected_pq,
        })
    );

    // Calldata floor includes signature_gas (32 non-zero bytes -> floor 22_280 + signature_gas).
    let data = Bytes::from(vec![0xff; 32]);
    let res_ecdsa = run_transfer(0, 22_280, data.clone()).unwrap();
    assert!(res_ecdsa.is_success());
    assert_eq!(res_ecdsa.gas_used(), 22_280);

    let pq_floor = 22_280 + ML_DSA_65_SIGNATURE_GAS;
    let res_pq = run_transfer(ML_DSA_65_SIGNATURE_GAS, pq_floor, data.clone()).unwrap();
    assert!(res_pq.is_success());
    assert_eq!(res_pq.gas_used(), pq_floor);
    assert_eq!(
        run_transfer(ML_DSA_65_SIGNATURE_GAS, pq_floor - 1, data).unwrap_err(),
        EVMError::Transaction(InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: pq_floor,
            gas_limit: pq_floor - 1,
        })
    );
}

/// An otherwise valid transfer of the given type, optionally carrying one authorization
/// (whose authority is invalid, so applying it is a no-op).
fn admissibility_tx(
    tx_type: u8,
    signature_gas: u64,
    with_auth_list: bool,
) -> SeismicTransaction<TxEnv> {
    let mut base = TxEnv {
        tx_type,
        caller: address!("0x0000000000000000000000000000000000001234"),
        kind: TxKind::Call(address!("0x0000000000000000000000000000000000005678")),
        gas_limit: 1_000_000,
        gas_price: 1,
        ..Default::default()
    };
    if tx_type == TransactionType::Eip4844 {
        base.blob_hashes = vec![B256::right_padding_from(&[VERSIONED_HASH_VERSION_KZG])];
        base.max_fee_per_blob_gas = 1;
    }
    if with_auth_list {
        base.set_recovered_authorization(vec![RecoveredAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::ZERO,
                address: Address::ZERO,
                nonce: 0,
            },
            RecoveredAuthority::Invalid,
        )]);
    }
    SeismicTransaction::new(base).with_signature_gas(signature_gas)
}

/// Runs `tx` through `transact`, `replay` and `inspect`, each on a fresh EVM.
fn run_on_every_entry_point(
    tx: SeismicTransaction<TxEnv>,
) -> [Result<bool, EVMError<Infallible, InvalidTransaction>>; 3] {
    let ctx = || {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            tx.base.caller,
            AccountInfo {
                balance: U256::from(1_000_000_000_000_000_000u64),
                ..Default::default()
            },
        );
        Context::seismic_with_random_rng_key().with_db(db)
    };
    [
        ctx()
            .build_seismic_evm()
            .transact_one(tx.clone())
            .map(|result| result.is_success()),
        ctx()
            .modify_tx_chained(|env| *env = tx.clone())
            .build_seismic_evm()
            .replay()
            .map(|result| result.result.is_success()),
        ctx()
            .build_seismic_evm_with_inspector(NoOpInspector)
            .inspect_one_tx(tx.clone())
            .map(|result| result.is_success()),
    ]
}

/// A post-quantum signature (`signature_gas != 0`) is admissible only on EIP-2930, EIP-1559
/// and Seismic transactions without an authorization list. ECDSA transactions
/// (`signature_gas == 0`) of every type, with or without an authorization list, are unaffected.
#[rstest]
#[case::pq_seismic_with_auth_list(SEISMIC_TX_TYPE, TX_SIGNATURE_GAS, true, false)]
#[case::pq_eip2930_with_auth_list(TransactionType::Eip2930 as u8, TX_SIGNATURE_GAS, true, false)]
#[case::pq_eip1559_with_auth_list(TransactionType::Eip1559 as u8, TX_SIGNATURE_GAS, true, false)]
#[case::pq_legacy(TransactionType::Legacy as u8, TX_SIGNATURE_GAS, false, false)]
#[case::pq_eip4844(TransactionType::Eip4844 as u8, TX_SIGNATURE_GAS, false, false)]
#[case::pq_eip7702(TransactionType::Eip7702 as u8, TX_SIGNATURE_GAS, true, false)]
#[case::pq_eip2930(TransactionType::Eip2930 as u8, TX_SIGNATURE_GAS, false, true)]
#[case::pq_eip1559(TransactionType::Eip1559 as u8, TX_SIGNATURE_GAS, false, true)]
#[case::pq_seismic(SEISMIC_TX_TYPE, TX_SIGNATURE_GAS, false, true)]
#[case::ecdsa_seismic_with_auth_list(SEISMIC_TX_TYPE, 0, true, true)]
#[case::ecdsa_legacy(TransactionType::Legacy as u8, 0, false, true)]
#[case::ecdsa_eip4844(TransactionType::Eip4844 as u8, 0, false, true)]
#[case::ecdsa_eip7702(TransactionType::Eip7702 as u8, 0, true, true)]
fn test_pq_signature_admissibility(
    #[case] tx_type: u8,
    #[case] signature_gas: u64,
    #[case] with_auth_list: bool,
    #[case] admissible: bool,
) {
    let expected = if admissible {
        Ok(true)
    } else {
        Err(EVMError::Transaction(
            InvalidTransaction::PqSignatureNotSupported,
        ))
    };
    let results =
        run_on_every_entry_point(admissibility_tx(tx_type, signature_gas, with_auth_list));
    assert_eq!(results, [expected.clone(), expected.clone(), expected]);
}

/// Any non-zero signature gas marks the transaction as post-quantum signed, and every type
/// other than EIP-2930, EIP-1559 and Seismic is rejected, including unknown custom types.
#[test]
fn test_validate_pq_signature_admissibility_is_keyed_on_nonzero_signature_gas() {
    let unknown_custom_type = 0x7E;
    for tx_type in [TransactionType::Legacy as u8, unknown_custom_type] {
        assert_eq!(
            validate_pq_signature_admissibility(admissibility_tx(tx_type, 0, false)),
            Ok(())
        );
        assert_eq!(
            validate_pq_signature_admissibility(admissibility_tx(tx_type, 1, false)),
            Err(InvalidTransaction::PqSignatureNotSupported)
        );
    }
    assert_eq!(
        validate_pq_signature_admissibility(admissibility_tx(SEISMIC_TX_TYPE, 1, false)),
        Ok(())
    );
}

#[test]
fn test_check_initial_tx_gas_saturates_without_overflow() {
    let near_max = InitialAndFloorGas::new(u64::MAX - 10, 0);
    assert_eq!(
        check_initial_tx_gas(near_max, u64::MAX - 1, ML_DSA_65_SIGNATURE_GAS).err(),
        Some(InvalidTransaction::CallGasCostMoreThanGasLimit {
            gas_limit: u64::MAX - 1,
            initial_gas: u64::MAX,
        })
    );

    let floor_near_max = InitialAndFloorGas::new(0, u64::MAX - 10);
    assert_eq!(
        check_initial_tx_gas(floor_near_max, u64::MAX - 1, ML_DSA_65_SIGNATURE_GAS).err(),
        Some(InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: u64::MAX,
            gas_limit: u64::MAX - 1,
        })
    );
}

#[test]
fn ml_dsa_65_call_charges_for_calldata_and_only_the_outer_signature() {
    use crate::precompiles::ml_dsa_65_verify::{
        ML_DSA_65_VERIFY_ADDRESS, ML_DSA_65_VERIFY_INPUT_LEN,
    };
    use revm::precompile::u64_to_address;

    // All nonzero so the Prague floor dominates even after the 12,000 gas verification.
    // The invalid signature still has to travel with the transaction.
    let data = Bytes::from(vec![0xff; ML_DSA_65_VERIFY_INPUT_LEN]);
    let floor = 21_000 + 40 * data.len() as u64;
    for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
        let mut evm = Context::seismic_with_random_rng_key()
            .with_db(InMemoryDB::default())
            .build_seismic_evm();
        let tx = SeismicTransaction::new(TxEnv {
            tx_type: TransactionType::Eip1559 as u8,
            kind: TxKind::Call(u64_to_address(ML_DSA_65_VERIFY_ADDRESS)),
            data: data.clone(),
            gas_limit: floor + signature_gas,
            ..Default::default()
        })
        .with_signature_gas(signature_gas);
        let result = evm.transact_one(tx).unwrap();
        assert!(result.is_success());
        assert_eq!(result.output().unwrap().as_ref(), &[0; 32]);
        assert_eq!(result.gas_used(), floor + signature_gas);
    }
}

#[rstest]
#[case::ecdsa(0)]
#[case::ml_dsa_65(ML_DSA_65_SIGNATURE_GAS)]
fn test_validate_env_enforces_max_initcode_size_on_wire_input(#[case] signature_gas: u64) {
    let max_initcode = revm::primitives::eip3860::MAX_INITCODE_SIZE;
    let plaintext = Bytes::from(vec![0x00; max_initcode - 16]);
    let oversized_wire = Bytes::from(vec![0xaa; max_initcode + 1]);
    let exact_wire = Bytes::from(vec![0xaa; max_initcode]);

    let mut evm_oversized = Context::seismic_with_random_rng_key()
        .modify_tx_chained(|tx| {
            tx.base.tx_type = 0x4a;
            tx.base.kind = TxKind::Create;
            tx.base.data = plaintext.clone();
            tx.wire_input = Some(oversized_wire);
            tx.signature_gas = signature_gas;
            tx.base.gas_limit = 10_000_000;
        })
        .build_seismic_evm();

    let handler =
        SeismicHandler::<_, EVMError<_, InvalidTransaction>, EthFrame<EthInterpreter>>::new();
    assert_eq!(
        handler.validate_env(&mut evm_oversized),
        Err(EVMError::Transaction(
            InvalidTransaction::CreateInitCodeSizeLimit
        ))
    );

    let mut evm_exact = Context::seismic_with_random_rng_key()
        .modify_tx_chained(|tx| {
            tx.base.tx_type = 0x4a;
            tx.base.kind = TxKind::Create;
            tx.base.data = plaintext;
            tx.wire_input = Some(exact_wire);
            tx.signature_gas = signature_gas;
            tx.base.gas_limit = 10_000_000;
        })
        .build_seismic_evm();
    assert!(handler.validate_env(&mut evm_exact).is_ok());
}

#[rstest]
#[case::ecdsa(0)]
#[case::ml_dsa_65(ML_DSA_65_SIGNATURE_GAS)]
fn test_wire_input_metering_uses_per_tx_signature_gas(#[case] signature_gas: u64) {
    let caller = address!("0x0000000000000000000000000000000000001234");
    let recipient = address!("0x0000000000000000000000000000000000005678");

    // Plaintext is 32 zero bytes, but signed ciphertext on the wire is 48 non-zero bytes
    // (simulating AES-GCM 16-byte auth tag overhead + random ciphertext bytes).
    let plaintext = Bytes::from(vec![0x00; 32]);
    let wire_input = Bytes::from(vec![0xab; 48]);

    // CALL: 48 non-zero bytes => initial = 21_000 + 48*16 = 21_768, floor = 21_000 + 48*40 = 22_920.
    let expected_call_initial = 21_768 + signature_gas;
    let expected_call_floor = 22_920 + signature_gas;

    let tx_call = SeismicTransaction::new(TxEnv {
        tx_type: 0x4a,
        caller,
        kind: TxKind::Call(recipient),
        data: plaintext.clone(),
        gas_limit: expected_call_floor,
        gas_price: 1,
        ..Default::default()
    })
    .with_wire_input(Some(wire_input.clone()))
    .with_signature_gas(signature_gas);

    let gas = validate_initial_tx_gas(&tx_call, SpecId::PRAGUE).unwrap();
    assert_eq!(
        (gas.initial_gas, gas.floor_gas),
        (expected_call_initial, expected_call_floor)
    );

    // Execute through SeismicHandler and confirm receipt gas_used matches wire_input floor + signature_gas.
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        caller,
        AccountInfo {
            balance: U256::from(10_000_000u64),
            ..Default::default()
        },
    );
    let mut evm = Context::seismic_with_random_rng_key()
        .with_db(db.clone())
        .build_seismic_evm();
    let res = evm.transact_one(tx_call.clone()).unwrap();
    assert!(res.is_success());
    assert_eq!(res.gas_used(), expected_call_floor);

    // One gas below floor must be rejected with GasFloorMoreThanGasLimit.
    let mut underfunded_call = tx_call;
    underfunded_call.base.gas_limit = expected_call_floor - 1;
    let mut evm = Context::seismic_with_random_rng_key()
        .with_db(db)
        .build_seismic_evm();
    assert_eq!(
        evm.transact_one(underfunded_call).unwrap_err(),
        EVMError::Transaction(InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor: expected_call_floor,
            gas_limit: expected_call_floor - 1,
        })
    );

    // CREATE: 48 non-zero bytes => 2 initcode words (4 gas), initial = 53_000 + 48*16 + 4 = 53_772,
    // floor = 21_000 + 48*40 = 22_920.
    let expected_create_initial = 53_772 + signature_gas;
    let expected_create_floor = 22_920 + signature_gas;
    let tx_create = SeismicTransaction::new(TxEnv {
        tx_type: 0x4a,
        caller,
        kind: TxKind::Create,
        data: plaintext,
        gas_limit: expected_create_initial,
        ..Default::default()
    })
    .with_wire_input(Some(wire_input))
    .with_signature_gas(signature_gas);

    let gas = validate_initial_tx_gas(&tx_create, SpecId::PRAGUE).unwrap();
    assert_eq!(
        (gas.initial_gas, gas.floor_gas),
        (expected_create_initial, expected_create_floor)
    );
}
