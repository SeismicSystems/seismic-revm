use crate::GasPayment;
use auto_impl::auto_impl;
use revm::{
    context::TxEnv,
    context_interface::transaction::Transaction,
    handler::SystemCallTx,
    primitives::{Address, Bytes, TxKind, B256, U256},
};

#[auto_impl(&, &mut, Box, Arc)]
pub trait SeismicTxTr: Transaction {
    /// tx hash of the transaction
    fn tx_hash(&self) -> B256;

    /// Original calldata when execution uses decrypted bytes.
    fn wire_input(&self) -> Option<&Bytes>;

    /// Whether this transaction failed calldata decryption.
    fn decryption_failed(&self) -> bool;

    /// Whether this transaction executes as an authenticated signed read (an RPC read) rather than
    /// a mined state-changing transaction. Both are `tx_type == 74`; this is the finer distinction,
    /// set by the node at tx-env construction.
    fn signed_read(&self) -> bool;

    /// Signed payment metadata; standard transactions use Auto.
    fn gas_payment(&self) -> GasPayment;

    /// Intrinsic gas charged for this transaction's signature (`0` for ECDSA,
    /// [`crate::handler::ML_DSA_65_SIGNATURE_GAS`] for ML-DSA-65).
    fn signature_gas(&self) -> u64;
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SeismicTransaction<T: Transaction> {
    pub base: T,
    /// tx hash of the transaction. Used for domain separation in the RNG.
    pub tx_hash: B256,
    /// Whether this transaction failed decryption. Used for handling execution and metering.
    pub decryption_failed: bool,
    /// The immutable signed input used to meter a decrypted transaction.
    #[cfg_attr(feature = "serde", serde(default))]
    pub wire_input: Option<Bytes>,
    /// Whether this tx executes as an authenticated signed read (RPC read) vs a mined write. Set by
    /// the node at tx-env construction; both a signed read and a mined Seismic write are tx_type 74.
    pub signed_read: bool,
    /// Public payment choice carried unchanged from the signed transaction.
    pub gas_payment: GasPayment,
    /// Intrinsic gas charged for this transaction's signature (`0` for ECDSA,
    /// [`crate::handler::ML_DSA_65_SIGNATURE_GAS`] for ML-DSA-65).
    #[cfg_attr(feature = "serde", serde(default))]
    pub signature_gas: u64,
}

impl<T: Transaction> SeismicTransaction<T> {
    pub fn new(base: T) -> Self {
        Self {
            base,
            tx_hash: B256::ZERO,
            decryption_failed: false,
            wire_input: None,
            signed_read: false,
            gas_payment: GasPayment::Auto,
            signature_gas: 0,
        }
    }

    pub fn with_wire_input(mut self, wire_input: Option<Bytes>) -> Self {
        self.wire_input = wire_input;
        self
    }

    pub fn with_gas_payment(mut self, gas_payment: GasPayment) -> Self {
        self.gas_payment = gas_payment;
        self
    }

    pub fn with_signature_gas(mut self, signature_gas: u64) -> Self {
        self.signature_gas = signature_gas;
        self
    }

    pub fn with_tx_hash(mut self, tx_hash: B256) -> Self {
        self.tx_hash = tx_hash;
        self
    }

    pub fn with_decryption_failed(mut self, failed: bool) -> Self {
        self.decryption_failed = failed;
        self
    }

    pub fn with_signed_read(mut self, signed_read: bool) -> Self {
        self.signed_read = signed_read;
        self
    }
}

impl<T: Transaction> std::ops::Deref for SeismicTransaction<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl<T: Transaction> std::ops::DerefMut for SeismicTransaction<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

impl<T: Transaction> From<T> for SeismicTransaction<T> {
    fn from(base: T) -> Self {
        Self::new(base)
    }
}

impl Default for SeismicTransaction<TxEnv> {
    fn default() -> Self {
        Self {
            base: TxEnv::default(),
            tx_hash: B256::ZERO,
            decryption_failed: false,
            wire_input: None,
            signed_read: false,
            gas_payment: GasPayment::Auto,
            signature_gas: 0,
        }
    }
}

impl<T: Transaction> Transaction for SeismicTransaction<T> {
    type AccessListItem<'a>
        = T::AccessListItem<'a>
    where
        T: 'a;
    type Authorization<'a>
        = T::Authorization<'a>
    where
        T: 'a;

    fn tx_type(&self) -> u8 {
        self.base.tx_type()
    }

    fn caller(&self) -> Address {
        self.base.caller()
    }

    fn gas_limit(&self) -> u64 {
        self.base.gas_limit()
    }

    fn value(&self) -> U256 {
        self.base.value()
    }

    fn input(&self) -> &Bytes {
        self.base.input()
    }

    fn nonce(&self) -> u64 {
        self.base.nonce()
    }

    fn kind(&self) -> TxKind {
        self.base.kind()
    }

    fn chain_id(&self) -> Option<u64> {
        self.base.chain_id()
    }

    fn access_list(&self) -> Option<impl Iterator<Item = Self::AccessListItem<'_>>> {
        self.base.access_list()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.base.max_priority_fee_per_gas()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.base.max_fee_per_gas()
    }

    fn gas_price(&self) -> u128 {
        self.base.gas_price()
    }

    fn blob_versioned_hashes(&self) -> &[B256] {
        self.base.blob_versioned_hashes()
    }

    fn max_fee_per_blob_gas(&self) -> u128 {
        self.base.max_fee_per_blob_gas()
    }

    fn effective_gas_price(&self, base_fee: u128) -> u128 {
        self.base.effective_gas_price(base_fee)
    }

    fn authorization_list_len(&self) -> usize {
        self.base.authorization_list_len()
    }

    fn authorization_list(&self) -> impl Iterator<Item = Self::Authorization<'_>> {
        self.base.authorization_list()
    }
}

impl<T: Transaction> SeismicTxTr for SeismicTransaction<T> {
    fn wire_input(&self) -> Option<&Bytes> {
        self.wire_input.as_ref()
    }

    fn tx_hash(&self) -> B256 {
        self.tx_hash
    }

    fn decryption_failed(&self) -> bool {
        self.decryption_failed
    }

    fn signed_read(&self) -> bool {
        self.signed_read
    }

    fn gas_payment(&self) -> GasPayment {
        self.gas_payment
    }

    fn signature_gas(&self) -> u64 {
        self.signature_gas
    }
}

impl<TX: Transaction + SystemCallTx> SystemCallTx for SeismicTransaction<TX> {
    fn new_system_tx_with_caller(
        caller: Address,
        system_contract_address: Address,
        data: Bytes,
    ) -> Self {
        SeismicTransaction::new(TX::new_system_tx_with_caller(
            caller,
            system_contract_address,
            data,
        ))
    }
}
