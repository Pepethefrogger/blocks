use std::fmt::Debug;
use std::ops::Deref;
use std::rc::Rc;

use crate::util::CancellationToken;

use ring::signature;
use ring::signature::Ed25519KeyPair;
use ring::signature::KeyPair;

use ring::signature::UnparsedPublicKey;
use sha3::{Digest, Sha3_512};

use crate::book::UnspentOutputSet;

type Hash = sha3::digest::Output<Sha3_512>;

pub const MAX_TRANSACTION_INPUTS: usize = 10;
pub const MAX_TRANSACTION_OUTPUTS: usize = 10;
pub const MAX_BLOCK_TRANSACTION_SIZE: usize = 10;
pub const COINBASE_AMOUNT: u64 = 100;

pub const HASH_LENGTH_CHECK: usize = 1;

#[derive(PartialOrd, Ord, PartialEq, Eq, Clone, Copy, Hash, Default)]
pub struct TxHash(Hash);

impl Debug for TxHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        hex(self.0.as_ref(), f)
    }
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Clone, Copy, Hash, Default)]
pub struct BlockHash(Hash);

impl Debug for BlockHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        hex(self.0.as_ref(), f)
    }
}

pub struct Key(Ed25519KeyPair);

impl Key {
    pub fn seed(seed: &[u8]) -> Self {
        let mut seed_whole = [0u8; 32];
        let len = seed.len().min(32);
        seed_whole[..len].copy_from_slice(seed);
        let key = Ed25519KeyPair::from_seed_unchecked(&seed_whole).unwrap();
        Self(key)
    }

    pub fn address(&self) -> Address {
        Address(*self.0.public_key())
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.0.sign(msg).into()
    }
}

#[derive(Clone, Copy)]
pub struct Address(<Ed25519KeyPair as KeyPair>::PublicKey);

impl PartialEq for Address {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}

impl Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        hex(self.0.as_ref(), f)
    }
}

impl Address {
    fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        UnparsedPublicKey::new(&signature::ED25519, &self.0)
            .verify(message, signature.0.as_ref())
            .is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct Input {
    pub transaction: Rc<Transaction>,
    pub output_idx: u64,
}

impl Input {
    fn output(&self) -> Result<&Output, TransactionCheckFailure> {
        self.transaction
            .outputs
            .get(self.output_idx as usize)
            .ok_or(TransactionCheckFailure::NonExistingOutput)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub recipient: Address,
    pub amount: u64,
}

#[derive(Debug)]
pub enum TransactionCheckFailure {
    NoInputsDefined,
    InputsDefineMultipleSenders,
    BadSignature,
    NonExistingUnspentOutput,
    OutputsExceedInputs,
    TooManyInputs,
    TooManyOutputs,
    ZeroOutput,
    NonExistingOutput,
}

fn hex(slice: &[u8], f: &mut std::fmt::Formatter) -> std::fmt::Result {
    write!(f, "0x")?;
    for b in slice {
        write!(f, "{:x}", b)?
    }
    Ok(())
}

const SIGNATURE_LEN: usize = 64;
pub struct Signature([u8; SIGNATURE_LEN]);

impl Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        hex(&self.0, f)
    }
}

impl Default for Signature {
    fn default() -> Self {
        Self([0; SIGNATURE_LEN])
    }
}

impl From<signature::Signature> for Signature {
    fn from(value: signature::Signature) -> Self {
        Self(
            value
                .as_ref()
                .try_into()
                .expect("signature should have valid length"),
        )
    }
}

#[derive(Debug)]
pub struct Transaction {
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub signature: Signature,
    pub hash: TxHash,

    // Cached fields
    pub excedent: u64,
    pub address: Option<Address>,
}

impl Transaction {
    fn hash<'a>(
        inputs: impl IntoIterator<Item = &'a Input>,
        outputs: impl IntoIterator<Item = &'a Output>,
    ) -> TxHash {
        let mut hasher = Sha3_512::new();
        for i in inputs {
            hasher.update(i.transaction.hash.0);
            hasher.update(i.output_idx.to_le_bytes());
        }

        for o in outputs {
            hasher.update(o.recipient.0);
            hasher.update(o.amount.to_le_bytes());
        }

        TxHash(hasher.finalize())
    }

    fn spend_data(
        inputs: &Vec<Input>,
        outputs: &Vec<Output>,
    ) -> Result<(u64, Option<Address>), TransactionCheckFailure> {
        let mut input = 0;
        let mut address = None;
        for i in inputs {
            let output = i.output()?;
            if output.amount == 0 {
                return Err(TransactionCheckFailure::ZeroOutput);
            }
            match address {
                Some(address) => {
                    if output.recipient != address {
                        return Err(TransactionCheckFailure::InputsDefineMultipleSenders);
                    }
                }
                None => {
                    let _ = address.insert(output.recipient);
                }
            }

            input += output.amount;
        }

        let output = outputs.iter().fold(0, |acc, o| acc + o.amount);

        println!("Inputs: {}, Outputs: {}", input, output);
        let excedent = match input.checked_sub(output) {
            Some(diff) => diff,
            None => return Err(TransactionCheckFailure::OutputsExceedInputs),
        };

        Ok((excedent, address))
    }

    pub fn unchecked(
        inputs: Vec<Input>,
        outputs: Vec<Output>,
        signature: Signature,
    ) -> Result<Self, TransactionCheckFailure> {
        let (excedent, address) = Self::spend_data(&inputs, &outputs)?;

        let hash = Self::hash(&inputs, &outputs);
        Ok(Self {
            inputs,
            outputs,
            signature,
            hash,
            excedent,
            address,
        })
    }

    pub fn verified(
        inputs: Vec<Input>,
        outputs: Vec<Output>,
        signature: Signature,
    ) -> Result<Self, TransactionCheckFailure> {
        if inputs.len() == 0 {
            return Err(TransactionCheckFailure::NoInputsDefined);
        }
        if inputs.len() > MAX_TRANSACTION_INPUTS {
            return Err(TransactionCheckFailure::TooManyInputs);
        }

        if outputs.len() > MAX_TRANSACTION_OUTPUTS {
            return Err(TransactionCheckFailure::TooManyOutputs);
        }

        let tx = Self::unchecked(inputs, outputs, signature)?;
        tx.check_signature()?;

        Ok(tx)
    }

    pub fn confirmed(
        inputs: Vec<Input>,
        outputs: Vec<Output>,
        signature: Signature,
        book: &UnspentOutputSet,
    ) -> Result<Self, TransactionCheckFailure> {
        let tx = Self::verified(inputs, outputs, signature)?;

        for i in &tx.inputs {
            if !book.contains_key(&(i.transaction.hash, i.output_idx)) {
                return Err(TransactionCheckFailure::NonExistingUnspentOutput);
            }
        }
        Ok(tx)
    }

    pub fn signed(inputs: Vec<Input>, outputs: Vec<Output>, key: &Key) -> Self {
        assert!(inputs.len() <= MAX_TRANSACTION_INPUTS);
        assert!(outputs.len() <= MAX_TRANSACTION_OUTPUTS);
        assert!(outputs.len() > 0);
        let hash = Self::hash(&inputs, &outputs);
        let signature = key.sign(&hash.0).into();

        let (excedent, address) = Self::spend_data(&inputs, &outputs).expect("this shouldn't fail");
        Self {
            inputs,
            outputs,
            signature,
            hash,
            excedent,
            address,
        }
    }

    pub fn verify_coinbase<'a>(
        outputs: Vec<Output>,
        transactions: impl Iterator<Item = &'a Transaction>,
    ) -> Result<Self, TransactionCheckFailure> {
        let empty = Vec::<Input>::new();
        let hash = Self::hash(&empty, &outputs);
        let tx = Self {
            inputs: empty,
            outputs,
            signature: Default::default(),
            hash,
            excedent: 0,
            address: None,
        };

        tx.check_coinbase(transactions)?;

        Ok(tx)
    }

    pub fn coinbase(outputs: Vec<Output>) -> Self {
        assert!(outputs.len() <= MAX_TRANSACTION_OUTPUTS);
        assert!(outputs.len() > 0);
        let empty = Vec::<Input>::new();
        let hash = Self::hash(&empty, &outputs);
        Self {
            inputs: empty,
            outputs,
            signature: Default::default(),
            hash,
            address: None,
            excedent: 0,
        }
    }

    fn check_signature(&self) -> Result<(), TransactionCheckFailure> {
        let address = match self.address {
            Some(address) => address,
            None => return Ok(()),
        };

        let hash = self.hash;
        if address.verify(&hash.0, &self.signature) {
            return Ok(());
        }

        return Err(TransactionCheckFailure::BadSignature);
    }

    pub fn check_coinbase<'a>(
        &self,
        transactions: impl Iterator<Item = &'a Transaction>,
    ) -> Result<(), TransactionCheckFailure> {
        assert!(self.inputs.len() == 0);
        if self.outputs.len() > MAX_TRANSACTION_OUTPUTS {
            return Err(TransactionCheckFailure::TooManyOutputs);
        }

        let excedent = transactions.fold(0, |acc, t| acc + t.excedent);

        let output = self.outputs.iter().fold(0, |acc, o| acc + o.amount);
        if output > excedent + COINBASE_AMOUNT {
            return Err(TransactionCheckFailure::OutputsExceedInputs);
        }

        Ok(())
    }
}

#[derive(Debug)]
pub enum BlockCheckFailure {
    TransactionCheckFailure(TransactionCheckFailure),
    InvalidNonce,
    TooManyTransactions,
    NoTransactions,
}

impl From<TransactionCheckFailure> for BlockCheckFailure {
    fn from(value: TransactionCheckFailure) -> Self {
        Self::TransactionCheckFailure(value)
    }
}

#[derive(Debug)]
pub struct Block {
    pub transactions: Vec<Rc<Transaction>>,
    pub previous_block: Option<Rc<Block>>,
    pub nonce: u64,
    pub hash: BlockHash,
    pub height: u64,
}

impl Block {
    pub fn hash<'a>(
        transactions: &Vec<Rc<Transaction>>,
        previous_block: Option<&BlockHash>,
        nonce: u64,
    ) -> BlockHash {
        let mut hasher = Sha3_512::new();
        for t in transactions {
            hasher.update(t.hash.0);
        }
        previous_block.map(|p| hasher.update(p.0));
        hasher.update(nonce.to_le_bytes());

        BlockHash(hasher.finalize())
    }

    fn verify_hash(hash: BlockHash) -> bool {
        let first: [u8; HASH_LENGTH_CHECK] = hash.0[0..HASH_LENGTH_CHECK].try_into().unwrap();
        first == [0; HASH_LENGTH_CHECK]
    }

    fn new(
        transactions: Vec<Rc<Transaction>>,
        previous_block: Option<Rc<Block>>,
        nonce: u64,
        hash: BlockHash,
    ) -> Self {
        let height = previous_block.as_ref().map(|b| b.height + 1).unwrap_or(1);
        Self {
            transactions,
            previous_block,
            nonce,
            hash,
            height,
        }
    }

    pub fn verified(
        transactions: Vec<Rc<Transaction>>,
        previous_block: Option<Rc<Block>>,
        nonce: u64,
    ) -> Result<Self, BlockCheckFailure> {
        if transactions.len() == 0 {
            return Err(BlockCheckFailure::NoTransactions);
        }
        if transactions.len() > MAX_BLOCK_TRANSACTION_SIZE {
            return Err(BlockCheckFailure::TooManyTransactions);
        }

        let coinbase = &transactions[0];
        if coinbase.inputs.len() == 0 {
            coinbase.check_coinbase(transactions.iter().skip(1).map(|t| t.deref()))?;
        }

        let prev_hash = previous_block.as_ref().map(|b| &b.hash);
        let hash = Self::hash(&transactions, prev_hash, nonce);
        if !Self::verify_hash(hash) {
            return Err(BlockCheckFailure::InvalidNonce);
        }
        Ok(Self::new(transactions, previous_block, nonce, hash))
    }

    pub fn mine_async(
        mut transactions: Vec<Rc<Transaction>>,
        previous_block: Option<Rc<Block>>,
        miner_address: Address,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        assert!(transactions.len() <= MAX_BLOCK_TRANSACTION_SIZE - 1);
        let excedent = transactions.iter().fold(0, |acc, t| acc + t.excedent);
        let coinbase = Transaction::coinbase(vec![Output {
            recipient: miner_address,
            amount: COINBASE_AMOUNT + excedent,
        }])
        .into();
        transactions.insert(0, coinbase);

        Self::mine_raw_async(transactions, previous_block, cancellation)
    }

    pub fn mine(
        transactions: Vec<Rc<Transaction>>,
        previous_block: Option<Rc<Block>>,
        miner_address: Address,
    ) -> Self {
        let cancellation = CancellationToken::new();
        Self::mine_async(transactions, previous_block, miner_address, &cancellation)
            .expect("token never should have been cancelled")
    }

    pub fn mine_raw_async(
        transactions: Vec<Rc<Transaction>>,
        previous_block: Option<Rc<Block>>,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        assert!(transactions.len() <= MAX_BLOCK_TRANSACTION_SIZE);
        let prev_hash = previous_block.as_ref().map(|b| &b.hash);

        let mut nonce = 0;
        let mut hash = Self::hash(&transactions, prev_hash, nonce);
        while !Self::verify_hash(hash) {
            if cancellation.cancelled() {
                return None;
            }
            nonce += 1;
            hash = Self::hash(&transactions, prev_hash, nonce);
        }

        Some(Self::new(transactions, previous_block, nonce, hash))
    }

    pub fn mine_raw(transactions: Vec<Rc<Transaction>>, previous_block: Option<Rc<Block>>) -> Self {
        let cancellation = CancellationToken::new();
        Self::mine_raw_async(transactions, previous_block, &cancellation)
            .expect("token never should have been cancelled")
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, rc::Rc, thread};

    use super::*;

    #[test]
    fn transaction_verify() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;
        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 30,
        }];
        let transaction = Transaction::signed(inputs, outputs, &key);

        Transaction::confirmed(
            transaction.inputs,
            transaction.outputs,
            transaction.signature,
            &book,
        )
        .expect("should be a valid transaction");
    }

    #[test]
    #[should_panic(expected = "OutputsExceedInputs")]
    fn transaction_fails_with_invalid_amount() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 400,
        }];

        Transaction::signed(inputs, outputs, &key);
    }

    #[test]
    #[should_panic(expected = "InputsDefineMultipleSenders")]
    fn transaction_fails_with_invalid_inputs() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output1 = Output {
            recipient: address,
            amount: 100,
        };
        let output2 = Output {
            recipient: Key::seed(&[1, 4, 29]).address(),
            amount: 100,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output1, output2]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);
        book.insert((hash, 1), address);

        let inputs = vec![
            Input {
                transaction: previous.clone(),
                output_idx: 0,
            },
            Input {
                transaction: previous,
                output_idx: 1,
            },
        ];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 100,
        }];
        Transaction::signed(inputs, outputs, &key);
    }

    #[test]
    fn transaction_fails_with_invalid_signature() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 30,
        }];

        let fake_signature = key.sign(&[1, 14, 24]).into();
        let mut transaction = Transaction::signed(inputs, outputs, &key);
        transaction.signature = fake_signature;

        let err = Transaction::confirmed(
            transaction.inputs,
            transaction.outputs,
            transaction.signature,
            &book,
        );

        assert!(matches!(err, Err(TransactionCheckFailure::BadSignature)));
    }

    #[test]
    fn transaction_coinbase_verify() {
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: COINBASE_AMOUNT,
        }];

        let transaction = Transaction::coinbase(outputs);

        Transaction::verify_coinbase(transaction.outputs, vec![].iter())
            .expect("should be a valid transaction");
    }

    #[test]
    fn transaction_coinbase_fails_with_invalid_amount() {
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 301 + COINBASE_AMOUNT,
        }];

        let transaction = Transaction::coinbase(outputs);

        let err = Transaction::verify_coinbase(transaction.outputs, vec![].iter());

        assert!(matches!(
            err,
            Err(TransactionCheckFailure::OutputsExceedInputs)
        ));
    }

    #[test]
    fn block_verify() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 30,
        }];
        let transaction = Transaction::signed(inputs, outputs, &key);

        let transactions = vec![transaction.into()];

        let block = Block::mine_raw(transactions, None);

        Block::verified(block.transactions, block.previous_block, block.nonce)
            .expect("should be valid block");
    }

    #[test]
    fn block_verify_with_coinbase() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 30,
        }];
        let transaction = Transaction::signed(inputs, outputs, &key);

        let miner_address = Key::seed(&[4, 50, 12]).address();
        let block = Block::mine(vec![transaction.into()], None, miner_address);

        Block::verified(block.transactions, block.previous_block, block.nonce)
            .expect("should be valid block");
    }

    #[test]
    fn block_fails_with_invalid_coinbase() {
        let key = Key::seed(&[5, 10, 25]);
        let address = key.address();

        let output = Output {
            recipient: address,
            amount: 200,
        };
        let previous = Rc::new(Transaction::coinbase(vec![output]));
        let hash: TxHash = previous.hash;

        let mut book: UnspentOutputSet = HashMap::new();
        book.insert((hash, 0), address);

        let inputs = vec![Input {
            transaction: previous,
            output_idx: 0,
        }];
        let outputs = vec![Output {
            recipient: Key::seed(&[1, 50, 12]).address(),
            amount: 30,
        }];
        let transaction = Transaction::signed(inputs, outputs, &key);

        let miner_address = Key::seed(&[4, 50, 12]).address();
        let coinbase = Transaction::coinbase(vec![Output {
            recipient: miner_address,
            amount: 8 * COINBASE_AMOUNT,
        }]);
        let block = Block::mine_raw(vec![coinbase.into(), transaction.into()], None);

        let err = Block::verified(block.transactions, block.previous_block, block.nonce);
        assert!(matches!(
            err,
            Err(BlockCheckFailure::TransactionCheckFailure(
                TransactionCheckFailure::OutputsExceedInputs
            ))
        ));
    }

    #[test]
    fn block_mine_async() {
        let key = Key::seed(&[1, 4, 10]);
        let addr = key.address();

        let cancel = CancellationToken::new();

        thread::scope(|s| {
            s.spawn(|| {
                let block = Block::mine_async(vec![], None, addr, &cancel);
                assert!(block.is_none())
            });
            cancel.cancel();
        });
    }
}
