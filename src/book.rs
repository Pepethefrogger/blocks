use std::{collections::HashMap, rc::Rc};

use crate::{
    node::{BlockHeader, TransactionHeader},
    primitives::{
        Address, Block, BlockCheckFailure, BlockHash, Transaction, TransactionCheckFailure, TxHash,
    },
};

const INVALIDATE_TIP_DIFFERENCE: u64 = 6;

pub type UnspentOutputSet = HashMap<(TxHash, u64), Address>;

#[derive(Debug)]
pub enum AddBlockFailure {
    BlockCheckFailure(BlockCheckFailure),
    MissingTransactions(Vec<TxHash>),
    PreviousBlockNotFound,
}

impl From<BlockCheckFailure> for AddBlockFailure {
    fn from(value: BlockCheckFailure) -> Self {
        Self::BlockCheckFailure(value)
    }
}

impl<'a> Block {
    pub fn iter(&'a self) -> BlockIterator<'a> {
        BlockIterator { block: Some(self) }
    }
}

pub struct BlockIterator<'a> {
    block: Option<&'a Block>,
}

impl<'a> Iterator for BlockIterator<'a> {
    type Item = &'a Block;

    fn next(&mut self) -> Option<Self::Item> {
        let prev = self.block?;
        self.block = prev.previous_block.as_deref();
        Some(prev)
    }
}

#[derive(Clone, Debug)]
pub struct Tip {
    unspent_outputs: UnspentOutputSet,
    block: Rc<Block>,
}

pub type TransactionBook = HashMap<TxHash, Rc<Transaction>>;
pub type BlockBook = HashMap<BlockHash, Rc<Block>>;

#[derive(Debug)]
pub struct Tips(HashMap<BlockHash, Tip>);

impl Tips {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn longest_chain(&self) -> Option<&Tip> {
        self.0
            .iter()
            .map(|(_, t)| t)
            .max_by(|a, b| a.block.height.cmp(&b.block.height))
    }

    fn find_same_chain(block: &Block, hash: &BlockHash) -> bool {
        block.iter().find(|b| &b.hash == hash).is_some()
    }

    fn find_parent_tip(&self, hash: &BlockHash) -> Option<&Tip> {
        for (_, t) in &self.0 {
            if Self::find_same_chain(&t.block, hash) {
                return Some(t);
            }
        }

        None
    }

    fn insert(&mut self, k: BlockHash, v: Tip) -> Option<Tip> {
        self.0.insert(k, v)
    }

    pub fn filter_tips(&mut self) -> Option<()> {
        let max_chain_length = self.longest_chain()?.block.height;
        self.0
            .extract_if(|_, t| max_chain_length - t.block.height >= INVALIDATE_TIP_DIFFERENCE)
            .for_each(drop);
        Some(())
    }
}

pub struct Book {
    transaction_book: TransactionBook,
    blocks: BlockBook,
    tips: Tips,
    mempool: HashMap<TxHash, Rc<Transaction>>,
}

impl Book {
    pub fn new() -> Self {
        Self {
            transaction_book: HashMap::new(),
            blocks: HashMap::new(),
            mempool: HashMap::new(),
            tips: Tips::new(),
        }
    }

    pub fn register_tx(&mut self, tx: Transaction) {
        let tx = Rc::new(tx);
        let hash = tx.hash;
        self.mempool.entry(hash).or_insert(tx.clone());
        self.transaction_book.insert(hash, tx);
    }

    pub fn register_tx_header(
        &mut self,
        tx: TransactionHeader,
    ) -> Result<(), TransactionCheckFailure> {
        let tx = Transaction::verified(tx.inputs, tx.outputs, tx.signature)?;
        self.register_tx(tx);
        Ok(())
    }

    fn build_tip(block: Rc<Block>) -> Tip {
        let mut unspent_outputs: UnspentOutputSet = HashMap::new();
        for b in block.iter() {
            Self::update_unspent_transactions(&mut unspent_outputs, b);
        }

        Tip {
            unspent_outputs,
            block: block.clone(),
        }
    }

    fn update_unspent_transactions(unspent_outputs: &mut UnspentOutputSet, block: &Block) {
        let inputs = block.transactions.iter().flat_map(|t| &t.inputs);
        inputs.for_each(|i| {
            unspent_outputs.remove(&(i.transaction.hash, i.output_idx));
        });

        let outputs = block.transactions.iter().flat_map(|t| {
            t.outputs
                .iter()
                .enumerate()
                .map(|(i, o)| (o.recipient, i, t.hash))
        });
        outputs.for_each(|(r, i, t)| {
            unspent_outputs.insert((t, i as u64), r);
        });
    }

    pub fn add_block(&mut self, block: Rc<Block>) -> Result<(), AddBlockFailure> {
        let hash = block.hash;
        let previous = block.previous_block.clone();

        let new_tip = match previous.and_then(|p| self.tips.find_parent_tip(&p.hash)) {
            Some(t) => {
                let mut t = t.clone();
                Self::update_unspent_transactions(&mut t.unspent_outputs, &block);
                t.block = block.clone();
                t
            }
            None => Self::build_tip(block.clone()),
        };

        self.transaction_book.extend(
            block
                .transactions
                .iter()
                .map(|t| (t.hash.clone(), t.clone())),
        );
        self.tips.insert(hash, new_tip);
        self.blocks.insert(hash, block);

        Ok(())
    }

    pub fn add_block_header(&mut self, block: BlockHeader) -> Result<(), AddBlockFailure> {
        let mut found_tx = Vec::new();
        let mut missing_tx = Vec::new();

        for tx in &block.transactions {
            match self.transaction_book.get(tx) {
                Some(tx) => found_tx.push(tx.clone()),
                None => missing_tx.push(tx.clone()),
            }
        }

        if !missing_tx.is_empty() {
            return Err(AddBlockFailure::MissingTransactions(missing_tx));
        }

        let previous = match self.blocks.get(&block.previous_block) {
            Some(b) => b,
            None => return Err(AddBlockFailure::PreviousBlockNotFound),
        };

        let block = Block::verified(found_tx, Some(previous.clone()), block.nonce)?;

        self.add_block(block.into())?;

        Ok(())
    }

    pub fn balance(&self, address: Address) -> Option<u64> {
        self.tips
            .longest_chain()?
            .unspent_outputs
            .iter()
            .filter(|&(_, a)| a == &address)
            .map(|((h, o), _)| (h, o))
            .fold(0, |acc, (h, o)| {
                acc + self
                    .transaction_book
                    .get(h)
                    .and_then(|t| t.outputs.get(*o as usize).map(|o| o.amount))
                    .unwrap_or(0)
            })
            .into()
    }

    pub fn valid_transactions<'a>(&'a mut self) -> Option<impl Iterator<Item = Rc<Transaction>>> {
        let tip = self.tips.longest_chain()?;

        let mut unspent_outputs = tip.unspent_outputs.clone();

        let transactions = self
            .mempool
            .iter()
            .filter(move |(_, t)| {
                if t.inputs
                    .iter()
                    .all(|i| unspent_outputs.contains_key(&(i.transaction.hash, i.output_idx)))
                {
                    t.inputs.iter().for_each(|i| {
                        unspent_outputs.remove(&(i.transaction.hash, i.output_idx));
                    });
                    true
                } else {
                    false
                }
            })
            .map(|(_, t)| t.clone());

        Some(transactions)
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use crate::primitives::{COINBASE_AMOUNT, Input, Key, Output};

    use super::*;

    #[test]
    fn node_handles_fork_creates_two_tips() {
        let mut node = Book::new();
        let addr = Key::seed(&[1, 2, 3]).address();
        let addr2 = Key::seed(&[3, 5, 10]).address();

        let genesis = Rc::new(Block::mine(vec![], None, addr));
        node.add_block(genesis.clone()).unwrap();

        let b1 = Rc::new(Block::mine(vec![], Some(genesis.clone()), addr));
        let b2 = Rc::new(Block::mine(vec![], Some(genesis), addr2));

        let h1 = b1.hash;
        let h2 = b2.hash;

        node.add_block(b1).unwrap();
        node.add_block(b2).unwrap();

        assert!(node.blocks.contains_key(&h1));
        assert!(node.blocks.contains_key(&h2));

        println!("{:#?}", node.tips);

        let tips = node.tips.0.len();
        assert_eq!(tips, 3)
    }

    #[test]
    fn node_selects_longest_chain_as_tip() {
        let mut node = Book::new();
        let key = Key::seed(&[9, 9, 9]);
        let addr = key.address();

        let genesis = Rc::new(Block::mine(vec![], None, addr));
        let ghash = genesis.hash;
        node.add_block(genesis.clone()).unwrap();

        let mut parent = genesis;
        let mut last_hash = ghash;

        for _ in 0..5 {
            let block = Rc::new(Block::mine(vec![], Some(parent), addr));
            parent = block.clone();
            last_hash = block.hash;
            node.add_block(block).unwrap();
        }

        let tip = node.tips.longest_chain().unwrap();
        let tip_hashes: Vec<_> = tip.block.iter().map(|b| b.hash).collect();

        assert_eq!(tip_hashes[0], last_hash);
    }

    #[test]
    fn node_filters_double_spend_in_mempool() {
        let mut node = Book::new();
        let key = Key::seed(&[7, 7, 7]);
        let addr = key.address();

        let block = Rc::new(Block::mine(vec![], None, addr));
        let tx = block.transactions[0].clone();
        node.add_block(block).unwrap();

        let tx1 = Transaction::signed(
            vec![Input {
                transaction: tx.clone(),
                output_idx: 0,
            }],
            vec![Output {
                recipient: addr,
                amount: 1,
            }],
            &key,
        );

        let tx2 = Transaction::signed(
            vec![Input {
                transaction: tx,
                output_idx: 0,
            }],
            vec![Output {
                recipient: addr,
                amount: 4,
            }],
            &key,
        );

        node.register_tx(tx1);
        node.register_tx(tx2);

        let valid: Vec<_> = node.valid_transactions().unwrap().collect();

        assert_eq!(valid.len(), 1);
    }

    #[test]
    fn tips_get_filtered_by_chain_difference() {
        let mut node = Book::new();
        let key = Key::seed(&[8, 8, 8]);
        let addr = key.address();

        let genesis = Rc::new(Block::mine(vec![], None, addr));
        node.add_block(genesis.clone()).unwrap();

        let mut parent = genesis;

        for _ in 0..10 {
            let b = Rc::new(Block::mine(vec![], Some(parent), addr));
            parent = b.clone();
            node.add_block(b).unwrap();
        }

        node.tips.filter_tips();

        let tips = &node.tips.0;

        println!("Tips");
        println!("{:#?}", tips);

        assert!(tips.values().all(|t| t.block.height >= 4),);
    }

    #[test]
    fn node_correct_balance() {
        let mut node = Book::new();

        let key = Key::seed(&[1, 15, 29]);
        let address = key.address();

        let other_address = Key::seed(&[1, 24, 25]).address();

        let block = Rc::new(Block::mine(vec![], None, address));

        let tx = block.transactions[0].clone();

        node.add_block(block.clone()).unwrap();

        let inputs = vec![Input {
            transaction: tx,
            output_idx: 0,
        }];

        let outputs = vec![
            Output {
                recipient: address,
                amount: COINBASE_AMOUNT / 2,
            },
            Output {
                recipient: other_address,
                amount: COINBASE_AMOUNT / 2,
            },
        ];

        let tx = Transaction::signed(inputs, outputs, &key);

        let block = Rc::new(Block::mine_raw(vec![tx.into()], Some(block)));

        node.add_block(block).unwrap();

        let balance = node.balance(address).expect("should have balance");
        assert_eq!(balance, COINBASE_AMOUNT / 2);

        let balance = node.balance(other_address).expect("should have balance");
        assert_eq!(balance, COINBASE_AMOUNT / 2);
    }

    #[test]
    fn node_builds_tip_correctly() {
        let mut node = Book::new();

        let key = Key::seed(&[1, 54, 12]);
        let address = key.address();

        let block = Rc::new(Block::mine(vec![], None, address));
        let first_hash = block.hash;
        let first_tx_hash = block.transactions[0].hash;

        node.add_block(block.clone()).unwrap();

        let block = Rc::new(Block::mine(vec![], Some(block), address));
        let second_hash = block.hash;
        let second_tx_hash = block.transactions[0].hash;

        node.add_block(block.clone()).unwrap();

        let best_tip = node.tips.longest_chain().unwrap();
        let blocks: Vec<_> = best_tip.block.iter().map(|b| b.hash).collect();

        assert_eq!(blocks, vec![second_hash, first_hash]);

        assert!(best_tip.unspent_outputs.contains_key(&(first_tx_hash, 0)));
        assert!(best_tip.unspent_outputs.contains_key(&(second_tx_hash, 0)));
    }

    #[test]
    fn node_correct_transactions() {
        let mut node = Book::new();

        let key = Key::seed(&[1, 54, 12]);
        let address = key.address();

        let block = Rc::new(Block::mine(vec![], None, address));
        let mined_tx = block.transactions[0].clone();

        node.add_block(block.clone()).unwrap();

        println!("UNSPENT");
        println!("{:#?}", node.tips.longest_chain().unwrap().unspent_outputs);

        let other_key = Key::seed(&[1, 5, 124]);
        let other_address = other_key.address();

        let block = Rc::new(Block::mine(vec![], Some(block), other_address));
        let other_mined_tx = block.transactions[0].clone();

        node.add_block(block.clone()).unwrap();

        println!("UNSPENT");
        println!("{:#?}", node.tips.longest_chain().unwrap().unspent_outputs);

        let inputs = vec![Input {
            transaction: mined_tx,
            output_idx: 0,
        }];

        let outputs = vec![
            Output {
                recipient: other_address,
                amount: COINBASE_AMOUNT / 2,
            },
            Output {
                recipient: address,
                amount: COINBASE_AMOUNT / 2,
            },
        ];

        let tx = Transaction::signed(inputs, outputs, &key);

        node.register_tx(tx);

        let inputs = vec![Input {
            transaction: other_mined_tx,
            output_idx: 0,
        }];

        let outputs = vec![
            Output {
                recipient: other_address,
                amount: COINBASE_AMOUNT / 2,
            },
            Output {
                recipient: address,
                amount: COINBASE_AMOUNT / 2,
            },
        ];

        let tx = Transaction::signed(inputs, outputs, &key);

        node.register_tx(tx);

        println!("{:#?}", node.mempool);

        let valid_transactions: Vec<_> = node
            .valid_transactions()
            .expect("There should be transactions")
            .collect();

        println!("{:#?}", valid_transactions);

        assert_eq!(valid_transactions.len(), 2);
    }
}
