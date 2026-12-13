use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    ecdsa,
    hashes::Hash,
    key::{Keypair, TapTweak},
    opcodes::all::OP_CHECKMULTISIG,
    script::{Builder, PushBytesBuf},
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    transaction::Version,
    Amount, Block, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use bwk_qscan::{
    blocks::BlockFiles,
    bootstrap::{self, bootstrap, Source},
    db::{self, Coin, Db},
    script::OutputType,
    snapshot::Snapshot,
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

/// Spends the wallet's `input` to `outputs`, sending the rest minus `FEE` to
/// a fresh address.
fn send(rpc: &Client, input: (OutPoint, Amount), outputs: &[(ScriptBuf, Amount)]) -> Transaction {
    let sent: Amount = outputs.iter().map(|(_, amount)| *amount).sum();
    let change = rpc.new_address().unwrap();
    let output = outputs
        .iter()
        .cloned()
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
    signed.tx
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
        &[
            (reused.script_pubkey(), Amount::ONE_BTC),
            (reused.script_pubkey(), Amount::ONE_BTC),
        ],
    )
    .compute_txid();
    send(
        rpc,
        (OutPoint::new(funding, 0), Amount::ONE_BTC),
        &[(elsewhere.script_pubkey(), Amount::ONE_BTC - FEE - FEE)],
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
    let later = send(
        rpc,
        coinbase(rpc, 2),
        &[(reused.script_pubkey(), Amount::ONE_BTC)],
    )
    .compute_txid();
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

fn secret(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).unwrap()
}

fn public(seed: u8) -> PublicKey {
    PublicKey::new(secret(seed).public_key(&Secp256k1::new()))
}

fn p2wpkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&public(seed).wpubkey_hash().unwrap())
}

fn multisig(seeds: &[u8], required: i64) -> ScriptBuf {
    let mut builder = Builder::new().push_int(required);
    for seed in seeds {
        builder = builder.push_key(&public(*seed));
    }
    builder
        .push_int(seeds.len() as i64)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script()
}

fn push(bytes: &[u8]) -> PushBytesBuf {
    PushBytesBuf::try_from(bytes.to_vec()).unwrap()
}

/// The outputs this test holds the keys of, and can spend.
#[derive(Debug, Clone, Copy)]
enum Lock {
    P2pkh(u8),
    P2wpkh(u8),
    P2shP2wpkh(u8),
    /// 2-of-2.
    P2wshMultisig(u8, u8),
    /// Key path.
    P2tr(u8),
}

impl Lock {
    fn script_pubkey(self) -> ScriptBuf {
        match self {
            Self::P2pkh(seed) => ScriptBuf::new_p2pkh(&public(seed).pubkey_hash()),
            Self::P2wpkh(seed) => p2wpkh(seed),
            Self::P2shP2wpkh(seed) => p2wpkh(seed).to_p2sh(),
            Self::P2wshMultisig(a, b) => multisig(&[a, b], 2).to_p2wsh(),
            Self::P2tr(seed) => {
                let secp = Secp256k1::new();
                let (key, _) = Keypair::from_secret_key(&secp, &secret(seed)).x_only_public_key();
                ScriptBuf::new_p2tr(&secp, key, None)
            }
        }
    }
}

fn ecdsa_sig(hash: [u8; 32], seed: u8) -> Vec<u8> {
    let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(hash), &secret(seed));
    ecdsa::Signature::sighash_all(sig).to_vec()
}

/// Spends `prevout`, paying `lock`, to `to` minus `FEE`.
fn spend(rpc: &Client, prevout: OutPoint, txout: &TxOut, lock: Lock, to: ScriptBuf) -> OutPoint {
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prevout,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: txout.value - FEE,
            script_pubkey: to,
        }],
    };
    let mut cache = SighashCache::new(tx.clone());
    let all = EcdsaSighashType::All;
    let (script_sig, witness) = match lock {
        Lock::P2pkh(seed) => {
            let hash = cache
                .legacy_signature_hash(0, &txout.script_pubkey, all.to_u32())
                .unwrap();
            let script_sig = Builder::new()
                .push_slice(push(&ecdsa_sig(hash.to_byte_array(), seed)))
                .push_key(&public(seed))
                .into_script();
            (script_sig, Witness::new())
        }
        Lock::P2wpkh(seed) | Lock::P2shP2wpkh(seed) => {
            let program = p2wpkh(seed);
            let hash = cache
                .p2wpkh_signature_hash(0, &program, txout.value, all)
                .unwrap();
            let witness = Witness::from_slice(&[
                ecdsa_sig(hash.to_byte_array(), seed),
                public(seed).to_bytes(),
            ]);
            let script_sig = match lock {
                Lock::P2shP2wpkh(_) => Builder::new()
                    .push_slice(push(program.as_bytes()))
                    .into_script(),
                _ => ScriptBuf::new(),
            };
            (script_sig, witness)
        }
        Lock::P2wshMultisig(a, b) => {
            let witness_script = multisig(&[a, b], 2);
            let hash = cache
                .p2wsh_signature_hash(0, &witness_script, txout.value, all)
                .unwrap()
                .to_byte_array();
            let witness = Witness::from_slice(&[
                Vec::new(),
                ecdsa_sig(hash, a),
                ecdsa_sig(hash, b),
                witness_script.to_bytes(),
            ]);
            (ScriptBuf::new(), witness)
        }
        Lock::P2tr(seed) => {
            let secp = Secp256k1::new();
            let keypair = Keypair::from_secret_key(&secp, &secret(seed))
                .tap_tweak(&secp, None)
                .to_keypair();
            let hash = cache
                .taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&[txout]),
                    TapSighashType::Default,
                )
                .unwrap();
            let sig = secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &keypair);
            (ScriptBuf::new(), Witness::from_slice(&[sig.as_ref()]))
        }
    };
    tx.input[0].script_sig = script_sig;
    tx.input[0].witness = witness;
    rpc.send_raw_transaction(&tx).unwrap();
    OutPoint::new(tx.compute_txid(), 0)
}

/// The test chain up to a `dumptxoutset` snapshot at `height`, and the coins
/// paid to the test keys.
struct Chain {
    height: u64,
    snapshot: PathBuf,
    funding: Transaction,
    later: Transaction,
    /// Every output this test funded or spent to, by outpoint.
    outputs: BTreeMap<OutPoint, (TxOut, u64)>,
}

const SPENT: [u32; 5] = [0, 2, 4, 6, 8];

/// Funds every test type twice on reused scripts, spends one coin of each
/// after the funding, funds two of them again after the reveal, then takes a
/// snapshot. Mines `CONFIRMATIONS` blocks on top, so `sync` stops at the
/// snapshot.
fn build_chain(rpc: &Client, dir: &Path) -> Chain {
    mine(rpc, 110);
    let a = Lock::P2pkh(1);
    let b = Lock::P2wpkh(2);
    let c = Lock::P2shP2wpkh(3);
    let d = Lock::P2wshMultisig(4, 5);
    let t = Lock::P2tr(6);
    let uncompressed = PublicKey::new_uncompressed(public(7).inner);
    let x = Lock::P2wpkh(8);
    let coin = Amount::from_sat(10_000_000);
    let outputs = [
        a.script_pubkey(),
        a.script_pubkey(),
        b.script_pubkey(),
        b.script_pubkey(),
        c.script_pubkey(),
        c.script_pubkey(),
        d.script_pubkey(),
        d.script_pubkey(),
        t.script_pubkey(),
        ScriptBuf::new_p2pk(&uncompressed),
        // Exposed by the P2PK output above, which shows its key.
        ScriptBuf::new_p2pkh(&uncompressed.pubkey_hash()),
        x.script_pubkey(),
        x.script_pubkey(),
        multisig(&[9, 10], 1),
        // Exposed by the bare multisig output above.
        p2wpkh(9),
        p2wpkh(11),
    ];
    let funding_height = height(rpc) + 1;
    let funding = send(rpc, coinbase(rpc, 1), &outputs.map(|spk| (spk, coin)));
    mine(rpc, 1);

    let spend_height = height(rpc) + 1;
    let mut spent = BTreeMap::new();
    for (vout, lock) in SPENT.into_iter().zip([a, b, c, d, t]) {
        let prevout = OutPoint::new(funding.compute_txid(), vout);
        let txout = &funding.output[vout as usize];
        let to = rpc.new_address().unwrap().script_pubkey();
        let outpoint = spend(rpc, prevout, txout, lock, to.clone());
        spent.insert(
            outpoint,
            (
                TxOut {
                    value: txout.value - FEE,
                    script_pubkey: to,
                },
                spend_height,
            ),
        );
    }
    mine(rpc, 1);

    let later_height = height(rpc) + 1;
    let later = send(
        rpc,
        coinbase(rpc, 2),
        &[a.script_pubkey(), d.script_pubkey(), p2wpkh(12)].map(|spk| (spk, coin)),
    );
    mine(rpc, 1);

    let snapshot = dir.join("utxo.dat");
    rpc.dump_tx_out_set(snapshot.to_str().unwrap(), "latest")
        .unwrap();
    let chain_height = height(rpc);
    mine(rpc, CONFIRMATIONS);

    let mut all = spent;
    for (tx, at) in [(&funding, funding_height), (&later, later_height)] {
        for (vout, txout) in (0..).zip(&tx.output) {
            all.insert(OutPoint::new(tx.compute_txid(), vout), (txout.clone(), at));
        }
    }
    Chain {
        height: chain_height,
        snapshot,
        funding,
        later,
        outputs: all,
    }
}

fn blocks_dir(node: &Node) -> PathBuf {
    node.workdir().join("regtest").join("blocks")
}

/// The exposed coins `outpoints` should give, from what was sent.
fn coins(rpc: &Client, chain: &Chain, outpoints: &[OutPoint]) -> BTreeMap<OutPoint, Coin> {
    outpoints
        .iter()
        .map(|outpoint| {
            let (txout, at) = &chain.outputs[outpoint];
            let coin = Coin {
                amount: txout.value,
                output_type: OutputType::of(&txout.script_pubkey),
                time: block_time(rpc, *at),
            };
            (*outpoint, coin)
        })
        .collect()
}

#[test]
fn snapshot_holds_the_unspent_coins() {
    let (tmp, node, _) = start_node();
    let rpc = &node.client;
    let chain = build_chain(rpc, tmp.path());

    let snapshot = Snapshot::open(&chain.snapshot, Network::Regtest).unwrap();
    assert_eq!(
        snapshot.base,
        rpc.get_block_hash(chain.height)
            .unwrap()
            .block_hash()
            .unwrap()
    );
    let coins: HashMap<OutPoint, _> = snapshot
        .map(|coin| {
            let coin = coin.unwrap();
            (coin.outpoint, coin)
        })
        .collect();
    for (outpoint, (txout, at)) in &chain.outputs {
        let funded_and_spent =
            outpoint.txid == chain.funding.compute_txid() && SPENT.contains(&outpoint.vout);
        match coins.get(outpoint) {
            Some(coin) => {
                assert!(!funded_and_spent, "{outpoint} was spent");
                assert_eq!(&coin.txout, txout);
                assert_eq!(u64::from(coin.height), *at);
            }
            None => assert!(funded_and_spent, "{outpoint} is missing"),
        }
    }
}

#[test]
fn block_files_hold_the_chain() {
    let (tmp, node, _) = start_node();
    let rpc = &node.client;
    let chain = build_chain(rpc, tmp.path());
    let dir = blocks_dir(&node);
    assert_ne!(fs::read(dir.join("xor.dat")).unwrap(), [0; 8]);

    let files = BlockFiles::open(&dir, Network::Regtest).unwrap();
    let mut stored = HashMap::new();
    let mut bytes = Vec::new();
    for path in &files.files {
        let mut reader = files.reader(path).unwrap();
        while reader.next_block(&mut bytes).unwrap() {
            let block: Block = deserialize(&bytes).unwrap();
            stored.insert(block.block_hash(), bytes.clone());
        }
    }
    for height in 0..=chain.height {
        let hash = rpc.get_block_hash(height).unwrap().block_hash().unwrap();
        let block = rpc.get_block(hash).unwrap();
        assert_eq!(stored[&hash], serialize(&block), "block {height}");
    }
}

#[test]
fn bootstrap_matches_ordered_sync() {
    let (tmp, node, peer) = start_node();
    let rpc = &node.client;
    let chain = build_chain(rpc, tmp.path());
    let dir = TempDir::new().unwrap();
    let sync_config = Config {
        peer,
        network: Network::Regtest,
        cache_bytes: CACHE_BYTES,
        workers: WORKERS,
        lookahead: LOOKAHEAD,
    };
    let stop = AtomicBool::new(false);

    let ordered = dir.path().join("ordered.db");
    sync(&sync_config, &ordered, &stop).unwrap();
    let ordered_db = Db::open(&ordered).unwrap();
    assert_eq!(
        u64::from(ordered_db.tip().unwrap().unwrap().height),
        chain.height
    );
    let funding = chain.funding.compute_txid();
    let later = chain.later.compute_txid();
    let expected = coins(
        rpc,
        &chain,
        &[1, 3, 5, 7, 9, 10, 13, 14]
            .map(|vout| OutPoint::new(funding, vout))
            .into_iter()
            .chain([0, 1].map(|vout| OutPoint::new(later, vout)))
            .collect::<Vec<_>>(),
    );
    assert_eq!(exposed(&ordered_db), expected);

    let sources = [
        ("files.db", Source::BlockFiles(blocks_dir(&node))),
        ("peer.db", Source::Peer),
    ];
    let mut bootstrapped = Vec::new();
    for (name, source) in sources {
        let config = bootstrap::Config {
            peer,
            network: Network::Regtest,
            source,
            workers: WORKERS,
            tmp: dir.path().to_path_buf(),
        };
        let path = dir.path().join(name);
        let tip = bootstrap(&config, &chain.snapshot, &path).unwrap();
        assert_eq!(Some(tip), ordered_db.tip().unwrap());
        let db = Db::open(&path).unwrap();
        assert_eq!(exposed(&db), expected, "{name}");
        assert!(matches!(
            bootstrap(&config, &chain.snapshot, &path),
            Err(bootstrap::Error::NotEmpty(_))
        ));
        bootstrapped.push((path, db));
    }

    // After the snapshot: reveal x, whose other coin is hidden in the
    // bootstrapped dbs, and pay again keys revealed before the snapshot.
    let x = OutPoint::new(funding, 11);
    let to = rpc.new_address().unwrap().script_pubkey();
    spend(rpc, x, &chain.outputs[&x].0, Lock::P2wpkh(8), to);
    let receipts = send(
        rpc,
        coinbase(rpc, 3),
        &[
            Lock::P2pkh(1).script_pubkey(),
            Lock::P2wpkh(2).script_pubkey(),
            Lock::P2wpkh(8).script_pubkey(),
            p2wpkh(13),
        ]
        .map(|spk| (spk, Amount::from_sat(1_000_000))),
    );
    mine(rpc, 1 + CONFIRMATIONS);

    sync(&sync_config, &ordered, &stop).unwrap();
    let expected = exposed(&ordered_db);
    let receipts = receipts.compute_txid();
    for vout in 0..3 {
        assert!(expected.contains_key(&OutPoint::new(receipts, vout)));
    }
    assert!(expected.contains_key(&OutPoint::new(funding, 12)));
    assert!(!expected.contains_key(&OutPoint::new(receipts, 3)));
    for (path, db) in &bootstrapped {
        sync(&sync_config, path, &stop).unwrap();
        assert_eq!(db.tip().unwrap(), ordered_db.tip().unwrap());
        assert_eq!(exposed(db), expected, "{}", path.display());
    }
}
