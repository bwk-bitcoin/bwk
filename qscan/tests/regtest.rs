use std::{collections::BTreeMap, net::SocketAddr, sync::atomic::AtomicBool};

use bitcoin::{
    absolute::LockTime, transaction::Version, Address, Amount, Network, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Witness,
};
use bwk_qscan::{
    db::{self, Coin, Db},
    script::OutputType,
    sync::{sync, Config},
};
use corepc_node::{Client, Conf, Node, P2P};
use temp_dir::TempDir;

// Matches the depth the sync stays behind the peer tip.
const CONFIRMATIONS: u64 = 6;
const FEE: Amount = Amount::from_sat(10_000);
const WORKERS: usize = 4;
const LOOKAHEAD: usize = 8;
// Writes after every block, so writes overlap apply as much as they can.
const CACHE_BYTES: usize = 1;

// The directory comes first so it outlives the node when dropped.
fn start_node() -> (TempDir, Node, SocketAddr) {
    let tmp = TempDir::with_prefix("bwk-qscan-bitcoind").unwrap();
    let mut conf = Conf::default();
    conf.p2p = P2P::Yes;
    conf.staticdir = Some(tmp.path().to_path_buf());
    let node = Node::from_downloaded_with_conf(&conf).unwrap();
    let peer = match node.p2p_connect(true).unwrap() {
        P2P::Connect(addr, _) => SocketAddr::V4(addr),
        _ => panic!(),
    };
    (tmp, node, peer)
}

fn height(rpc: &Client) -> u64 {
    rpc.get_block_count().unwrap().0
}

fn mine(rpc: &Client, blocks: u64) {
    for _ in 0..blocks {
        let address = rpc.new_address().unwrap();
        rpc.generate_to_address(1, &address).unwrap();
    }
}

fn coinbase(rpc: &Client, height: u64) -> (OutPoint, Amount) {
    let hash = rpc.get_block_hash(height).unwrap().block_hash().unwrap();
    let coinbase = &rpc.get_block(hash).unwrap().txdata[0];
    (
        OutPoint::new(coinbase.compute_txid(), 0),
        coinbase.output[0].value,
    )
}

/// Spends `input` to `outputs`, sending the rest minus `FEE` to a fresh
/// address, and returns the txid.
fn send(rpc: &Client, input: (OutPoint, Amount), outputs: &[(&Address, Amount)]) -> bitcoin::Txid {
    let sent: Amount = outputs.iter().map(|(_, amount)| *amount).sum();
    let change = rpc.new_address().unwrap();
    let output = outputs
        .iter()
        .map(|(address, amount)| (address.script_pubkey(), *amount))
        .chain([(change.script_pubkey(), input.1 - sent - FEE)])
        .map(|(script_pubkey, value)| TxOut {
            value,
            script_pubkey,
        })
        .collect();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: input.0,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output,
    };
    let signed = rpc
        .sign_raw_transaction_with_wallet(&tx)
        .unwrap()
        .into_model()
        .unwrap();
    assert!(signed.complete);
    rpc.send_raw_transaction(&signed.tx).unwrap();
    signed.tx.compute_txid()
}

fn block_time(rpc: &Client, height: u64) -> u32 {
    let hash = rpc.get_block_hash(height).unwrap().block_hash().unwrap();
    rpc.get_block(hash).unwrap().header.time
}

/// A wallet receive coin, which the node makes P2WPKH.
fn wallet_coin(amount: Amount, time: u32) -> Coin {
    Coin {
        amount,
        output_type: OutputType::P2wpkh,
        time,
    }
}

fn exposed(db: &Db) -> BTreeMap<OutPoint, Coin> {
    let mut exposed = BTreeMap::new();
    db.for_each_exposed(|outpoint, coin| {
        exposed.insert(outpoint, coin);
        Ok::<_, db::Error>(())
    })
    .unwrap();
    exposed
}

fn assert_tip(db: &Db, rpc: &Client) {
    let height = height(rpc) - CONFIRMATIONS;
    let tip = db.tip().unwrap().unwrap();
    assert_eq!(u64::from(tip.height), height);
    assert_eq!(
        tip.hash,
        rpc.get_block_hash(height).unwrap().block_hash().unwrap()
    );
}

#[test]
fn sync_tracks_reused_address() {
    let (_tmp, node, peer) = start_node();
    let rpc = &node.client;
    mine(rpc, 110);

    let reused = rpc.new_address().unwrap();
    let elsewhere = rpc.new_address().unwrap();
    let funding_height = height(rpc) + 1;
    let funding = send(
        rpc,
        coinbase(rpc, 1),
        &[(&reused, Amount::ONE_BTC), (&reused, Amount::ONE_BTC)],
    );
    send(
        rpc,
        (OutPoint::new(funding, 0), Amount::ONE_BTC),
        &[(&elsewhere, Amount::ONE_BTC - FEE - FEE)],
    );
    mine(rpc, 1 + CONFIRMATIONS);

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("qscan.db");
    let config = Config {
        peer,
        network: Network::Regtest,
        cache_bytes: CACHE_BYTES,
        workers: WORKERS,
        lookahead: LOOKAHEAD,
    };
    let stop = AtomicBool::new(false);
    let applied = sync(&config, &path, &stop).unwrap();
    let db = Db::open(&path).unwrap();
    assert_eq!(u64::from(applied), height(rpc) - CONFIRMATIONS);
    assert_tip(&db, rpc);
    let funding_time = block_time(rpc, funding_height);
    let expected = BTreeMap::from([(
        OutPoint::new(funding, 1),
        wallet_coin(Amount::ONE_BTC, funding_time),
    )]);
    assert_eq!(exposed(&db), expected);

    let later_height = height(rpc) + 1;
    let later = send(rpc, coinbase(rpc, 2), &[(&reused, Amount::ONE_BTC)]);
    mine(rpc, 1 + CONFIRMATIONS);

    let applied = sync(&config, &path, &stop).unwrap();
    assert_eq!(u64::from(applied), 1 + CONFIRMATIONS);
    assert_tip(&db, rpc);
    let later_time = block_time(rpc, later_height);
    let expected = BTreeMap::from([
        (
            OutPoint::new(funding, 1),
            wallet_coin(Amount::ONE_BTC, funding_time),
        ),
        (
            OutPoint::new(later, 0),
            wallet_coin(Amount::ONE_BTC, later_time),
        ),
    ]);
    assert_eq!(exposed(&db), expected);
}
