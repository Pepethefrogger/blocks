use crate::primitives::{BlockHash, Input, Output, Signature, TxHash};

pub struct TransactionHeader {
    pub hash: TxHash,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub signature: Signature,
}

pub struct BlockHeader {
    pub hash: BlockHash,
    pub transactions: Vec<TxHash>,
    pub previous_block: BlockHash,
    pub nonce: u64,
}

