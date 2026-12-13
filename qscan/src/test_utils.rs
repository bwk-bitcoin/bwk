//! Hand-built keys, scripts and blocks, and a store on a temporary db.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use bitcoin::{
    absolute::LockTime,
    block::{Header, Version as BlockVersion},
    hashes::Hash,
    key::TweakedPublicKey,
    opcodes::all::OP_CHECKMULTISIG,
    script::Builder,
    secp256k1::{Secp256k1, SecretKey},
    transaction::Version,
    Amount, Block, BlockHash, CompactTarget, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use temp_dir::TempDir;

use crate::{
    apply::apply_block,
    cache::Cache,
    db::{self, Coin, Db},
    delta::BlockDelta,
    script::{OutputType, ScriptKey},
    store::Store,
};

// A DER signature is 71 to 73 bytes; its content does not matter here.
pub const DUMMY_SIG: [u8; 72] = [0x30; 72];

pub fn key(seed: u8) -> PublicKey {
    let secret = SecretKey::from_slice(&[seed; 32]).unwrap();
    PublicKey::new(secret.public_key(&Secp256k1::new()))
}

pub fn hash(key: &PublicKey) -> ScriptKey {
    key.pubkey_hash().to_byte_array()
}

pub fn p2wpkh(key: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&key.wpubkey_hash().unwrap())
}

pub fn p2pkh(key: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&key.pubkey_hash())
}

pub fn p2tr(key: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(key.inner.into()))
}

pub fn multisig(keys: &[PublicKey]) -> ScriptBuf {
    keys.iter()
        .fold(Builder::new().push_int(1), |builder, key| {
            builder.push_key(key)
        })
        .push_int(keys.len() as i64)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script()
}

pub fn output(script_pubkey: ScriptBuf, sat: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sat),
        script_pubkey,
    }
}

pub fn coinbase(height: u32, output: Vec<TxOut>) -> Transaction {
    let input = TxIn {
        previous_output: OutPoint::null(),
        script_sig: Builder::new().push_int(height.into()).into_script(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };
    tx(vec![input], output)
}

/// A spend of `previous_output` whose witness reveals `key`, as a P2WPKH
/// spend does.
pub fn spend_witness(previous_output: OutPoint, key: &PublicKey) -> TxIn {
    TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::from_slice(&[DUMMY_SIG.to_vec(), key.to_bytes()]),
    }
}

/// A spend of `previous_output` that reveals no key, as a P2PK spend.
pub fn spend_bare(previous_output: OutPoint) -> TxIn {
    TxIn {
        previous_output,
        script_sig: Builder::new().push_slice(DUMMY_SIG).into_script(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

pub fn tx(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// A block whose header time is its height.
pub fn block(height: u32, txdata: Vec<Transaction>) -> Block {
    let header = Header {
        version: BlockVersion::TWO,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        time: height,
        bits: CompactTarget::from_consensus(0),
        nonce: 0,
    };
    Block { header, txdata }
}

pub fn outpoint(tx: &Transaction, vout: u32) -> OutPoint {
    OutPoint::new(tx.compute_txid(), vout)
}

pub fn coin(sat: u64, output_type: OutputType, time: u32) -> Coin {
    Coin {
        amount: Amount::from_sat(sat),
        output_type,
        time,
    }
}

/// Blocks 1 to 5 mixing every move: reveals by spend and by output, receipts
/// to revealed keys, spends of exposed and hidden coins.
pub fn scenario() -> Vec<Block> {
    let cb1 = coinbase(
        1,
        vec![
            output(p2wpkh(&key(1)), 1_000),
            output(p2wpkh(&key(1)), 2_000),
            output(p2pkh(&key(1)), 3_000),
            output(p2wpkh(&key(2)), 4_000),
            output(ScriptBuf::new_p2pk(&key(5)), 500),
        ],
    );
    let cb2 = coinbase(2, vec![output(p2wpkh(&key(3)), 100)]);
    let spend2 = tx(
        vec![spend_witness(outpoint(&cb1, 0), &key(1))],
        vec![output(p2wpkh(&key(9)), 900)],
    );
    let cb3 = coinbase(3, vec![output(p2wpkh(&key(1)), 600)]);
    let spend3 = tx(
        vec![spend_witness(outpoint(&cb1, 3), &key(2))],
        vec![output(p2wpkh(&key(3)), 3_900)],
    );
    let spend4 = tx(
        vec![spend_witness(outpoint(&cb2, 0), &key(3))],
        vec![output(p2pkh(&key(1)), 50)],
    );
    let spend5 = tx(
        vec![spend_witness(outpoint(&cb1, 1), &key(1))],
        vec![output(p2tr(&key(6)), 1_900)],
    );
    vec![
        block(1, vec![cb1.clone()]),
        block(2, vec![cb2, spend2]),
        block(3, vec![cb3, spend3]),
        block(4, vec![coinbase(4, vec![]), spend4]),
        block(
            5,
            vec![coinbase(5, vec![output(p2pkh(&key(5)), 70)]), spend5],
        ),
    ]
}

const DB_FILE: &str = "qscan.db";

/// A store and a writer on one temporary db, flushed by hand.
pub struct Harness {
    dir: TempDir,
    pub store: Store,
    pub writer: Db,
}

impl Harness {
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        Self::open(dir)
    }

    fn open(dir: TempDir) -> Self {
        let path = dir.path().join(DB_FILE);
        let store = Store::new(Db::open(&path).unwrap());
        let writer = Db::open(&path).unwrap();
        Self { dir, store, writer }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.path().join(DB_FILE)
    }

    /// Drops whatever was not flushed, as a crash does.
    pub fn reopen(self) -> Self {
        let Self { dir, store, writer } = self;
        drop(store);
        drop(writer);
        Self::open(dir)
    }

    pub fn apply(&mut self, height: u32, block: &Block) {
        self.apply_delta(height, BlockDelta::from_block(block));
    }

    pub fn apply_delta(&mut self, height: u32, delta: BlockDelta) {
        apply_block(&mut self.store, delta, height).unwrap();
        self.store.forget_written(height);
    }

    /// The delta of `block` with its rows prefetched from disk, as a fetch
    /// worker builds it.
    pub fn prefetched(&self, block: &Block) -> BlockDelta {
        let reader = Db::open_read_only(&self.path()).unwrap();
        let mut delta = BlockDelta::from_block(block);
        delta.prefetch(&reader).unwrap();
        delta
    }

    pub fn flush(&mut self) {
        let cache = self.store.freeze();
        self.write_frozen(cache);
    }

    pub fn write_frozen(&mut self, cache: Arc<Cache>) {
        self.write_frozen_until(cache, 0);
    }

    /// Writes `cache` and keeps it readable until apply passes `keep_until`.
    pub fn write_frozen_until(&mut self, cache: Arc<Cache>, keep_until: u32) {
        self.writer.write(&cache).unwrap();
        self.store.release(keep_until);
    }

    /// The exposed coins on disk.
    pub fn exposed(&self) -> BTreeMap<OutPoint, Coin> {
        let mut exposed = BTreeMap::new();
        self.writer
            .for_each_exposed(|outpoint, coin| {
                exposed.insert(outpoint, coin);
                Ok::<_, db::Error>(())
            })
            .unwrap();
        exposed
    }
}
