//! A Blindbit server that lies about outputs and spends must never make the
//! account believe it.

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};

use bitcoin::{
    bip158::GcsFilterWriter,
    hashes::{sha256, Hash},
    BlockHash, Network, OutPoint, Txid,
};
use bwk::bwk_electrum::{
    coin_store::{PaymentStatus, PaymentType},
    notification::{Notification, ValidationFailure},
    tx_store::Inclusion,
};
use bwk_sp::{
    account::{config::Config, Account},
    receiver::OutputSpendStatus,
};
use bwk_utils::test::regtest::wait_until;
use serde_json::{json, Value};

use common::{sign_and_finalize_v2, test_mnemonic, wait_for_oneshot_done, TestEnv};

const SETTLED: Duration = Duration::from_secs(60);

/// BIP158 basic filter parameters.
const FILTER_M: u64 = 784_931;
const FILTER_P: u8 = 19;

#[derive(Clone)]
enum Lie {
    /// Report every output under this transaction.
    Txid(Txid),
    /// Report every output with that much more value.
    ExtraValue(u64),
    /// Report the coin spent in the block `block_hash` at `height`.
    Spend {
        outpoint: OutPoint,
        height: u32,
        block_hash: BlockHash,
    },
    /// Report one more block than there is, at `height`, spending the coin. It
    /// goes by `block_hash`, the hash of the block below.
    FutureSpend {
        outpoint: OutPoint,
        height: u32,
        block_hash: BlockHash,
    },
}

/// The first bytes of the hash Blindbit publishes for a spent outpoint.
fn spent_hash(outpoint: &OutPoint, block_hash: BlockHash) -> [u8; 8] {
    let mut data = outpoint.txid.to_byte_array().to_vec();
    data.extend(outpoint.vout.to_le_bytes());
    data.extend(block_hash.to_byte_array());
    sha256::Hash::hash(&data).to_byte_array()[..8]
        .try_into()
        .unwrap()
}

fn spent_filter(outpoint: &OutPoint, block_hash: BlockHash) -> String {
    let key = block_hash.to_byte_array();
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut data = Vec::new();
    let mut writer = GcsFilterWriter::new(&mut data, k0, k1, FILTER_M, FILTER_P);
    writer.add_element(&spent_hash(outpoint, block_hash));
    writer.finish().unwrap();
    hex::encode(data)
}

impl Lie {
    /// The path to ask the real server: it has no answer for a made-up block,
    /// so that block gets the answer of the one below.
    fn upstream_path(&self, path: &str) -> String {
        match self {
            Self::FutureSpend { height, .. } => {
                path.replace(&format!("/{height}"), &format!("/{}", height - 1))
            }
            _ => path.to_string(),
        }
    }

    fn apply(&self, path: &str, answer: &mut Value) {
        match self {
            Self::Txid(txid) if path.starts_with("/utxos/") => {
                for utxo in answer.as_array_mut().unwrap() {
                    utxo["txid"] = json!(txid);
                }
            }
            Self::ExtraValue(extra) if path.starts_with("/utxos/") => {
                for utxo in answer.as_array_mut().unwrap() {
                    utxo["value"] = json!(utxo["value"].as_u64().unwrap() + extra);
                }
            }
            Self::FutureSpend { height, .. } if path == "/block-height" => {
                answer["block_height"] = json!(height);
            }
            Self::Spend {
                outpoint,
                height,
                block_hash,
            }
            | Self::FutureSpend {
                outpoint,
                height,
                block_hash,
            } => {
                if path == format!("/filter/spent/{height}") {
                    answer["data"] = json!(spent_filter(outpoint, *block_hash));
                } else if path == format!("/spent-index/{height}") {
                    *answer = json!({ "data": [hex::encode(spent_hash(outpoint, *block_hash))] });
                }
            }
            _ => {}
        }
    }
}

/// A Blindbit server relaying `upstream`, truthfully until told a [`Lie`].
struct LyingBlindbit {
    url: String,
    lie: Arc<Mutex<Option<Lie>>>,
}

impl LyingBlindbit {
    fn new(upstream: String) -> Self {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let lie = Arc::new(Mutex::new(None));
        let told = lie.clone();
        thread::spawn(move || {
            for stream in server.incoming().flatten() {
                let upstream = upstream.clone();
                let told = told.clone();
                thread::spawn(move || relay(stream, &upstream, &told));
            }
        });
        Self { url, lie }
    }

    fn tell(&self, lie: Option<Lie>) {
        *self.lie.lock().unwrap() = lie;
    }
}

/// Answer the one request of `stream` with what `upstream` answers, altered.
fn relay(mut stream: TcpStream, upstream: &str, told: &Mutex<Option<Lie>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request = String::new();
    if reader.read_line(&mut request).unwrap_or(0) == 0 {
        return;
    }
    let mut header = String::new();
    while reader.read_line(&mut header).unwrap() > 2 {
        header.clear();
    }
    let path = request.split_whitespace().nth(1).unwrap();
    let asked = match &*told.lock().unwrap() {
        Some(lie) => lie.upstream_path(path),
        None => path.to_string(),
    };
    let url = format!("{}{asked}", upstream.trim_end_matches('/'));
    let body = ureq::get(&url)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    let mut answer: Value = serde_json::from_str(&body).unwrap();
    if let Some(lie) = &*told.lock().unwrap() {
        lie.apply(path, &mut answer);
    }
    let body = answer.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn verifying_account(env: &mut TestEnv, name: &str, blindbit: &LyingBlindbit) -> Account {
    let (host, port) = env.electrum_endpoint();
    let mut config = Config::new(
        name.to_string(),
        Network::Regtest,
        test_mnemonic().to_string(),
        blindbit.url.clone(),
        "/unused".into(),
    )
    .unwrap()
    .with_persistence(None);
    config.set_electrum_endpoint(host, port);
    Account::new(config).unwrap()
}

fn tip_hash(env: &mut TestEnv) -> BlockHash {
    env.bitcoind
        .client
        .call("getblockhash", &[env.height.into()])
        .unwrap()
}

fn inclusion(account: &Account, outpoint: &OutPoint) -> Inclusion {
    account.get_coin(outpoint).unwrap().inclusion().clone()
}

fn is_proven(account: &Account, outpoint: &OutPoint) -> bool {
    matches!(inclusion(account, outpoint), Inclusion::Verified { .. })
}

fn only_coin_of(account: &Account, txid: Txid) -> OutPoint {
    let coins = account.coins();
    let mut outpoints = coins.keys().filter(|outpoint| outpoint.txid == txid);
    let outpoint = *outpoints.next().unwrap();
    assert!(outpoints.next().is_none());
    outpoint
}

fn refusals(notifications: &mpsc::Receiver<Notification>) -> Vec<ValidationFailure> {
    notifications
        .try_iter()
        .filter_map(|notification| match notification {
            Notification::ValidationFailed(failure) => Some(failure),
            _ => None,
        })
        .collect()
}

#[test]
fn test_malicious_blindbit() {
    let mut env = TestEnv::new();
    let blindbit = LyingBlindbit::new(env.url());

    test_a_made_up_transaction_is_never_confirmed(&mut env, &blindbit);
    test_a_raised_amount_is_refused(&mut env, &blindbit);
    test_a_false_spend_is_refused_and_a_true_one_proven(&mut env, &blindbit);
    test_a_spend_above_the_real_tip_is_not_recorded(&mut env, &blindbit);
}

fn test_a_made_up_transaction_is_never_confirmed(env: &mut TestEnv, blindbit: &LyingBlindbit) {
    let mut account = verifying_account(env, "made-up-tx", blindbit);
    let made_up = Txid::from_byte_array([0x42; 32]);
    blindbit.tell(Some(Lie::Txid(made_up)));
    env.fund_sp(&mut account, 0.5);
    let fake = only_coin_of(&account, made_up);

    blindbit.tell(None);
    let (txid, _) = env.fund_sp(&mut account, 0.1);
    let real = only_coin_of(&account, txid);

    // The pass proving the real coin asked for the fake one as well.
    assert!(wait_until(SETTLED, || is_proven(&account, &real)));
    assert!(matches!(
        inclusion(&account, &fake),
        Inclusion::ConfirmedUnverified { .. }
    ));
    let amount = account.get_coin(&real).unwrap().amount_sat();
    assert_eq!(account.spendable_coins().confirmed_balance, amount);
    assert_eq!(account.spendable_balance().to_sat(), amount);
    let state = account.spendable_coins();
    assert_eq!(state.unverified_coins, 1);
    assert_eq!(state.coins.keys().collect::<Vec<_>>(), vec![&real]);
    let payment = account
        .payment_history()
        .into_iter()
        .find(|payment| payment.txid == made_up.to_string())
        .unwrap();
    assert_eq!(payment.status, PaymentStatus::ConfirmedUnverified);
}

fn test_a_raised_amount_is_refused(env: &mut TestEnv, blindbit: &LyingBlindbit) {
    let mut account = verifying_account(env, "raised-amount", blindbit);
    let notifications = account.receiver().unwrap();
    blindbit.tell(Some(Lie::ExtraValue(1_000_000)));
    let (txid, _) = env.fund_sp(&mut account, 0.5);
    let coin = only_coin_of(&account, txid);

    assert!(wait_until(SETTLED, || matches!(
        inclusion(&account, &coin),
        Inclusion::VerifyFailed { .. }
    )));
    assert!(!account.get_coin(&coin).unwrap().is_spendable());
    assert_eq!(account.spendable_coins().confirmed_balance, 0);
    assert_eq!(account.spendable_balance().to_sat(), 0);
    assert!(wait_until(SETTLED, || refusals(&notifications).iter().any(
        |failure| matches!(failure, ValidationFailure::SpOutput(refused) if *refused == coin)
    )));
    blindbit.tell(None);
}

fn test_a_false_spend_is_refused_and_a_true_one_proven(
    env: &mut TestEnv,
    blindbit: &LyingBlindbit,
) {
    let mut account = verifying_account(env, "false-spend", blindbit);
    let notifications = account.receiver().unwrap();
    let (txid, _) = env.fund_sp(&mut account, 0.5);
    let coin = only_coin_of(&account, txid);
    assert!(wait_until(SETTLED, || is_proven(&account, &coin)));
    let amount = account.spendable_coins().confirmed_balance;
    assert_eq!(amount, account.get_coin(&coin).unwrap().amount_sat());

    env.mine(1);
    let block_hash = tip_hash(env);
    blindbit.tell(Some(Lie::Spend {
        outpoint: coin,
        height: env.height,
        block_hash,
    }));
    account.scan_oneshot(None).unwrap();
    wait_for_oneshot_done(&account, SETTLED);
    // The refusal is what proves the lie was told: the coin ends as it started.
    assert!(wait_until(SETTLED, || refusals(&notifications).iter().any(
        |failure| matches!(failure, ValidationFailure::SpSpend(refused) if *refused == coin)
    )));
    assert_eq!(
        account.get_coin(&coin).unwrap().status(),
        &OutputSpendStatus::Unspent
    );
    assert_eq!(account.spendable_coins().confirmed_balance, amount);
    blindbit.tell(None);

    let mut builder = account.tx_builder().feerate(1000);
    builder.send_to(env.taproot_addr(0), 100_000);
    for coin in builder.select_coins(100_000, 1000) {
        builder.add_input(coin);
    }
    let mut psbt = builder.generate_v2().unwrap();
    let spend = sign_and_finalize_v2(&account, test_mnemonic(), &mut psbt);
    // Not recorded in the account: it learns of its own spend from the chain.
    env.broadcast_and_mine(&spend);
    account.scan_oneshot(None).unwrap();
    wait_for_oneshot_done(&account, SETTLED);

    let spend_height = env.height;
    let is_spend_proven = || {
        matches!(
            account.get_coin(&coin).unwrap().status(),
            OutputSpendStatus::Spent {
                txid,
                inclusion: Inclusion::Verified { height, .. },
            } if *txid == spend.compute_txid().to_byte_array() && *height == spend_height
        )
    };
    assert!(wait_until(SETTLED, is_spend_proven));
    assert!(wait_until(SETTLED, || {
        account.payment_history().iter().any(|payment| {
            payment.txid == spend.compute_txid().to_string()
                && matches!(payment.payment_type, PaymentType::Send)
                && payment.status == PaymentStatus::Verified
        })
    }));
}

fn test_a_spend_above_the_real_tip_is_not_recorded(env: &mut TestEnv, blindbit: &LyingBlindbit) {
    let mut account = verifying_account(env, "future-spend", blindbit);
    let (txid, _) = env.fund_sp(&mut account, 0.5);
    let coin = only_coin_of(&account, txid);
    assert!(wait_until(SETTLED, || is_proven(&account, &coin)));
    let amount = account.spendable_coins().confirmed_balance;

    blindbit.tell(Some(Lie::FutureSpend {
        outpoint: coin,
        height: env.height + 1,
        block_hash: tip_hash(env),
    }));
    account.scan_oneshot(None).unwrap();
    wait_for_oneshot_done(&account, SETTLED);
    blindbit.tell(None);
    assert_eq!(
        account.get_coin(&coin).unwrap().status(),
        &OutputSpendStatus::Unspent
    );
    assert_eq!(account.spendable_coins().confirmed_balance, amount);
    assert_eq!(account.last_scanned_height(), Some(env.height));

    // The real block at that height is scanned once it comes.
    env.mine(1);
    account.scan_oneshot(None).unwrap();
    wait_for_oneshot_done(&account, SETTLED);
    assert_eq!(account.last_scanned_height(), Some(env.height));
    assert_eq!(account.spendable_coins().confirmed_balance, amount);
}
