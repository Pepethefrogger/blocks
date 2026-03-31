use std::{collections::HashMap, ops::Deref, rc::Rc};

use crate::primitives::{
    Address, Block, BlockCheckFailure, BlockHash, Output, Transaction, TxHash,
};

const INVALIDATE_TIP_DIFFERENCE: u64 = 6;

pub type UnspentOutputBook = HashMap<(TxHash, u64), Output>;

#[derive(Debug)]
pub enum AddBlockFailure {
    BlockCheckFailure(BlockCheckFailure),
    PreviousBlockNotFound,
}

#[derive(Debug)]
pub struct BlockIndex {
    pub chain_length: u64,
    pub block: Block,
    pub parent: Option<Rc<BlockIndex>>,
}

impl<'a> BlockIndex {
    pub fn iter(&'a self) -> BlockIterator<'a> {
        BlockIterator { block: Some(self) }
    }
}

pub struct BlockIterator<'a> {
    block: Option<&'a BlockIndex>,
}

impl<'a> Iterator for BlockIterator<'a> {
    type Item = &'a BlockIndex;

    fn next(&mut self) -> Option<Self::Item> {
        let prev = self.block?;
        self.block = prev.parent.as_deref();
        Some(prev)
    }
}

pub struct TxIndex {
    index: Rc<BlockIndex>,
    transaction_idx: usize,
}

impl Deref for TxIndex {
    type Target = Transaction;

    fn deref(&self) -> &Self::Target {
        &self.index.block.transactions[self.transaction_idx]
    }
}

#[derive(Clone, Debug)]
pub struct Tip {
    unspent_outputs: UnspentOutputBook,
    index: Rc<BlockIndex>,
}

pub type TransactionBook = HashMap<TxHash, TxIndex>;
pub type BlockBook = HashMap<BlockHash, Rc<BlockIndex>>;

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
            .max_by(|a, b| a.index.chain_length.cmp(&b.index.chain_length))
    }

    fn find_same_chain(block: &BlockIndex, hash: &BlockHash) -> bool {
        block.iter().find(|b| &b.block.hash == hash).is_some()
    }

    fn find_parent_tip(&self, hash: &BlockHash) -> Option<&Tip> {
        for (_, t) in &self.0 {
            if Self::find_same_chain(&t.index, hash) {
                return Some(t);
            }
        }

        None
    }

    fn insert(&mut self, k: BlockHash, v: Tip) -> Option<Tip> {
        self.0.insert(k, v)
    }

    pub fn filter_tips(&mut self) -> Option<()> {
        let max_chain_length = self.longest_chain()?.index.chain_length;
        self.0
            .extract_if(|_, t| max_chain_length - t.index.chain_length >= INVALIDATE_TIP_DIFFERENCE)
            .for_each(drop);
        Some(())
    }
}

pub struct Node {
    transaction_book: TransactionBook,
    blocks: BlockBook,
    tips: Tips,
    mempool: HashMap<TxHash, Rc<Transaction>>,
}

impl Node {
    pub fn new() -> Self {
        Self {
            transaction_book: HashMap::new(),
            blocks: HashMap::new(),
            mempool: HashMap::new(),
            tips: Tips::new(),
        }
    }

    pub fn register_tx(&mut self, tx: Transaction) {
        let hash = tx.hash;
        self.mempool.entry(hash).or_insert(tx.into());
    }

    pub fn next_block(&self, block: &Block) -> Option<&Block> {
        self.blocks.get(&block.previous_block?).map(|b| &b.block)
    }

    fn build_tip(index: Rc<BlockIndex>) -> Tip {
        let mut unspent_outputs: UnspentOutputBook = HashMap::new();
        for i in index.iter() {
            Self::update_unspent_transactions(&mut unspent_outputs, &i.block);
        }

        Tip {
            unspent_outputs,
            index: index.clone(),
        }
    }

    fn update_unspent_transactions(unspent_outputs: &mut UnspentOutputBook, block: &Block) {
        let inputs = block.transactions.iter().flat_map(|t| &t.inputs);
        inputs.for_each(|i| {
            unspent_outputs.remove(&(i.transaction, i.output_idx));
        });

        let outputs = block
            .transactions
            .iter()
            .flat_map(|t| t.outputs.iter().enumerate().map(|(i, o)| (i, o, t.hash)));
        outputs.for_each(|(i, o, t)| {
            unspent_outputs.insert((t, i as u64), *o);
        });
    }

    pub fn add_block(&mut self, block: Block) -> Result<(), AddBlockFailure> {
        let hash = block.hash;
        let previous = block.previous_block.clone();

        let new_index = match previous {
            Some(p) => {
                let parent_index = match self.blocks.get(&p) {
                    Some(b) => b.clone(),
                    None => return Err(AddBlockFailure::PreviousBlockNotFound),
                };
                Rc::new(BlockIndex {
                    chain_length: parent_index.chain_length + 1,
                    parent: Some(parent_index),
                    block,
                })
            }
            None => Rc::new(BlockIndex {
                chain_length: 1,
                parent: None,
                block,
            }),
        };

        let new_tip = match previous.and_then(|p| self.tips.find_parent_tip(&p)) {
            Some(t) => {
                let mut t = t.clone();
                Self::update_unspent_transactions(&mut t.unspent_outputs, &new_index.block);
                t.index = new_index.clone();
                t
            }
            None => Self::build_tip(new_index.clone()),
        };

        self.transaction_book
            .extend(
                new_index
                    .block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        (
                            t.hash.clone(),
                            TxIndex {
                                index: new_index.clone(),
                                transaction_idx: i,
                            },
                        )
                    }),
            );
        self.tips.insert(hash, new_tip);
        self.blocks.insert(hash, new_index);

        Ok(())
    }

    pub fn balance(&self, address: Address) -> Option<u64> {
        self.tips
            .longest_chain()?
            .unspent_outputs
            .iter()
            .map(|(_, o)| o)
            .filter(|o| o.recipient == address)
            .fold(0, |acc, o| acc + o.amount)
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
                    .all(|i| unspent_outputs.contains_key(&(i.transaction, i.output_idx)))
                {
                    t.inputs.iter().for_each(|i| {
                        unspent_outputs.remove(&(i.transaction, i.output_idx));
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
    use crate::primitives::{COINBASE_AMOUNT, Input, Key};

    use super::*;

    #[test]
    fn node_rejects_block_with_missing_parent() {
        let mut node = Node::new();
        let fake_parent = BlockHash::default();
        let block = Block::mine(vec![], Some(fake_parent), Key::seed(&[1]).address(), 0);
        let result = node.add_block(block);

        assert!(matches!(
            result,
            Err(AddBlockFailure::PreviousBlockNotFound)
        ));
    }

    #[test]
    fn node_handles_fork_creates_two_tips() {
        let mut node = Node::new();
        let addr = Key::seed(&[1, 2, 3]).address();
        let addr2 = Key::seed(&[3, 5, 10]).address();

        let genesis = Block::mine(vec![], None, addr, 0);
        let ghash = genesis.hash;
        node.add_block(genesis).unwrap();

        let b1 = Block::mine(vec![], Some(ghash), addr, 0);
        let b2 = Block::mine(vec![], Some(ghash), addr2, 0);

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
        let mut node = Node::new();
        let key = Key::seed(&[9, 9, 9]);
        let addr = key.address();

        let genesis = Block::mine(vec![], None, addr, 0);
        let ghash = genesis.hash;
        node.add_block(genesis).unwrap();

        let mut parent = ghash;
        let mut last_hash = ghash;

        for _ in 0..5 {
            let block = Block::mine(vec![], Some(parent), addr, 0);
            parent = block.hash;
            last_hash = block.hash;
            node.add_block(block).unwrap();
        }

        let tip = node.tips.longest_chain().unwrap();
        let tip_hashes: Vec<_> = tip.index.iter().map(|b| b.block.hash).collect();

        assert_eq!(tip_hashes[0], last_hash);
    }

    #[test]
    fn node_filters_double_spend_in_mempool() {
        let mut node = Node::new();
        let key = Key::seed(&[7, 7, 7]);
        let addr = key.address();

        let block = Block::mine(vec![], None, addr, 0);
        let tx_hash = block.transactions[0].hash;
        node.add_block(block).unwrap();

        let tx1 = Transaction::signed(
            vec![Input {
                transaction: tx_hash,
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
                transaction: tx_hash,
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
        let mut node = Node::new();
        let key = Key::seed(&[8, 8, 8]);
        let addr = key.address();

        let genesis = Block::mine(vec![], None, addr, 0);
        let ghash = genesis.hash;
        node.add_block(genesis).unwrap();

        let mut parent = ghash;

        for _ in 0..10 {
            let b = Block::mine(vec![], Some(parent), addr, 0);
            parent = b.hash;
            node.add_block(b).unwrap();
        }

        node.tips.filter_tips();

        let tips = &node.tips.0;

        assert!(tips.values().all(|t| t.index.chain_length >= 4));
    }

    #[test]
    fn node_correct_balance() {
        let mut node = Node::new();

        let key = Key::seed(&[1, 15, 29]);
        let address = key.address();

        let other_address = Key::seed(&[1, 24, 25]).address();

        let block = Block::mine(vec![], None, address, 0);
        let block_hash = block.hash;

        let tx_hash = block.transactions[0].hash;

        node.add_block(block).unwrap();

        let inputs = vec![Input {
            transaction: tx_hash,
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

        let block = Block::mine_raw(vec![tx], Some(block_hash));

        node.add_block(block).unwrap();

        let balance = node.balance(address).expect("should have balance");
        assert!(balance == COINBASE_AMOUNT / 2);

        let balance = node.balance(other_address).expect("should have balance");
        assert!(balance == COINBASE_AMOUNT / 2);
    }

    #[test]
    fn node_builds_tip_correctly() {
        let mut node = Node::new();

        let key = Key::seed(&[1, 54, 12]);
        let address = key.address();

        let block = Block::mine(vec![], None, address, 0);
        let first_hash = block.hash;
        let first_tx_hash = block.transactions[0].hash;

        node.add_block(block).unwrap();

        let block = Block::mine(vec![], Some(first_hash), address, 0);
        let second_hash = block.hash;
        let second_tx_hash = block.transactions[0].hash;

        node.add_block(block).unwrap();

        let best_tip = node.tips.longest_chain().unwrap();
        let blocks: Vec<_> = best_tip.index.iter().map(|i| i.block.hash).collect();

        assert_eq!(blocks, vec![second_hash, first_hash]);

        assert!(best_tip.unspent_outputs.contains_key(&(first_tx_hash, 0)));
        assert!(best_tip.unspent_outputs.contains_key(&(second_tx_hash, 0)));
    }

    #[test]
    fn node_correct_transactions() {
        let mut node = Node::new();

        let key = Key::seed(&[1, 54, 12]);
        let address = key.address();

        let block = Block::mine(vec![], None, address, 0);
        let block_hash = block.hash;
        let mined_tx_hash = block.transactions[0].hash;

        node.add_block(block).unwrap();

        println!("UNSPENT");
        println!("{:#?}", node.tips.longest_chain().unwrap().unspent_outputs);

        let other_key = Key::seed(&[1, 5, 124]);
        let other_address = other_key.address();

        let block = Block::mine(vec![], Some(block_hash), other_address, 0);
        let other_mined_tx_hash = block.transactions[0].hash;

        node.add_block(block).unwrap();

        println!("UNSPENT");
        println!("{:#?}", node.tips.longest_chain().unwrap().unspent_outputs);

        let inputs = vec![Input {
            transaction: mined_tx_hash,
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
            transaction: other_mined_tx_hash,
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
