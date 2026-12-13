use std::fmt;

use bitcoin::{
    hashes::{hash160, sha256, Hash},
    script::Instruction,
    PublicKey, Script, TxIn,
};

/// Groups the coins one key reveal exposes. P2PKH and P2WPKH use the pubkey
/// hash, so both types paying the same key link up. Any other script uses the
/// first 20 bytes of its sha256.
pub type ScriptKey = [u8; 20];

// Bitcoin Core keeps larger output scripts out of the UTXO set (script.h).
pub const MAX_SCRIPT_SIZE: usize = 10_000;
// Pay to anchor: OP_1 <0x4e73>.
const P2A_SCRIPT: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// The discriminants are stored on disk: never renumber them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum OutputType {
    P2pk = 0,
    P2pkh = 1,
    P2sh = 2,
    P2wpkh = 3,
    P2wsh = 4,
    P2tr = 5,
    P2a = 6,
    BareMultisig = 7,
    WitnessUnknown = 8,
    NonStandard = 9,
}

impl OutputType {
    pub fn of(spk: &Script) -> Self {
        if spk.is_p2pk() {
            Self::P2pk
        } else if spk.is_p2pkh() {
            Self::P2pkh
        } else if spk.is_p2sh() {
            Self::P2sh
        } else if spk.is_p2wpkh() {
            Self::P2wpkh
        } else if spk.is_p2wsh() {
            Self::P2wsh
        } else if spk.is_p2tr() {
            Self::P2tr
        } else if spk.as_bytes() == P2A_SCRIPT {
            Self::P2a
        } else if spk.is_multisig() {
            Self::BareMultisig
        } else if spk.is_witness_program() {
            Self::WitnessUnknown
        } else {
            Self::NonStandard
        }
    }

    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::P2pk),
            1 => Some(Self::P2pkh),
            2 => Some(Self::P2sh),
            3 => Some(Self::P2wpkh),
            4 => Some(Self::P2wsh),
            5 => Some(Self::P2tr),
            6 => Some(Self::P2a),
            7 => Some(Self::BareMultisig),
            8 => Some(Self::WitnessUnknown),
            9 => Some(Self::NonStandard),
            _ => None,
        }
    }

    /// The output itself shows the key: P2PK, P2TR (output key) or bare
    /// multisig.
    pub fn is_key_exposed(self) -> bool {
        matches!(self, Self::P2pk | Self::P2tr | Self::BareMultisig)
    }
}

impl fmt::Display for OutputType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::P2pk => "p2pk",
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
            Self::P2a => "p2a",
            Self::BareMultisig => "bare_multisig",
            Self::WitnessUnknown => "witness_unknown",
            Self::NonStandard => "nonstandard",
        };
        f.write_str(name)
    }
}

pub fn is_unspendable(spk: &Script) -> bool {
    spk.is_op_return() || spk.len() > MAX_SCRIPT_SIZE
}

pub fn script_key(spk: &Script) -> ScriptKey {
    match pubkey_hash(spk) {
        Some(hash) => hash,
        None => {
            let hash = sha256::Hash::hash(spk.as_bytes()).to_byte_array();
            let (key, _) = hash
                .split_first_chunk()
                .expect("sha256 is longer than a script key");
            *key
        }
    }
}

fn pubkey_hash(spk: &Script) -> Option<ScriptKey> {
    if !spk.is_p2pkh() && !spk.is_p2wpkh() {
        return None;
    }
    // The 20-byte hash is the only non-empty push of both templates.
    pushes(spk)
        .into_iter()
        .find_map(|push| ScriptKey::try_from(push).ok())
}

/// Keys of the public keys an output script shows (P2PK, bare multisig).
pub fn output_keys(spk: &Script) -> Vec<ScriptKey> {
    pubkey_hashes(&pushes(spk))
}

/// The keys a spendable output reveals by being created: those of the
/// public keys it shows, if its type shows them.
pub fn shown_keys(spk: &Script) -> Vec<ScriptKey> {
    if OutputType::of(spk).is_key_exposed() {
        output_keys(spk)
    } else {
        Vec::new()
    }
}

/// Keys of the public keys a spend reveals: every scriptSig push and witness
/// item that parses as a public key, plus the keys pushed by the redeem or
/// witness script, which is the last item.
pub fn revealed_keys(txin: &TxIn) -> Vec<ScriptKey> {
    let witness: Vec<&[u8]> = txin.witness.iter().collect();
    let mut keys = stack_keys(&pushes(&txin.script_sig));
    keys.extend(stack_keys(&witness));
    keys
}

/// Every key a spend may reveal, read from the input alone: the keys
/// `revealed_keys` finds, plus the last scriptSig push read as a P2SH redeem
/// script and the last witness item read as a P2WSH witness script. With the
/// spent coin unknown, every reading is kept: a wrong one is a key no coin
/// pays to. For the standard types this covers the key of the spent coin.
pub fn spend_keys(txin: &TxIn) -> Vec<ScriptKey> {
    let mut keys = revealed_keys(txin);
    if let Some(redeem_script) = pushes(&txin.script_sig).last() {
        keys.push(script_key(&Script::from_bytes(redeem_script).to_p2sh()));
    }
    if let Some(witness_script) = txin.witness.last() {
        keys.push(script_key(&Script::from_bytes(witness_script).to_p2wsh()));
    }
    keys
}

fn stack_keys(stack: &[&[u8]]) -> Vec<ScriptKey> {
    let mut keys = pubkey_hashes(stack);
    if let Some(script) = stack.last() {
        keys.extend(pubkey_hashes(&pushes(Script::from_bytes(script))));
    }
    keys
}

fn pushes(script: &Script) -> Vec<&[u8]> {
    script
        .instructions()
        .map_while(Result::ok)
        .filter_map(|instruction| match instruction {
            Instruction::PushBytes(push) => Some(push.as_bytes()),
            Instruction::Op(_) => None,
        })
        .collect()
}

// Hash the pushed bytes as they are, so the key matches the hash a P2PKH or
// P2WPKH output committed to.
fn pubkey_hashes(items: &[&[u8]]) -> Vec<ScriptKey> {
    items
        .iter()
        .filter(|item| PublicKey::from_slice(item).is_ok())
        .map(|item| hash160::Hash::hash(item).to_byte_array())
        .collect()
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::{sha256, Hash},
        opcodes::all::{OP_EQUAL, OP_SHA256},
        script::{Builder, PushBytesBuf},
        OutPoint, PublicKey, ScriptBuf, Sequence, TxIn, Witness,
    };

    use crate::{
        script::{
            is_unspendable, output_keys, revealed_keys, script_key, spend_keys, OutputType,
            ScriptKey,
        },
        test_utils::{hash, key, multisig, p2tr, DUMMY_SIG},
    };

    fn uncompressed(seed: u8) -> PublicKey {
        PublicKey::new_uncompressed(key(seed).inner)
    }

    fn input(script_sig: ScriptBuf, witness: &[Vec<u8>]) -> TxIn {
        TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::from_slice(witness),
        }
    }

    fn push(bytes: &[u8]) -> PushBytesBuf {
        PushBytesBuf::try_from(bytes.to_vec()).unwrap()
    }

    // Every type with its on-disk byte.
    const TYPES: [(OutputType, u8); 10] = [
        (OutputType::P2pk, 0),
        (OutputType::P2pkh, 1),
        (OutputType::P2sh, 2),
        (OutputType::P2wpkh, 3),
        (OutputType::P2wsh, 4),
        (OutputType::P2tr, 5),
        (OutputType::P2a, 6),
        (OutputType::BareMultisig, 7),
        (OutputType::WitnessUnknown, 8),
        (OutputType::NonStandard, 9),
    ];

    #[test]
    fn output_type_of_scripts() {
        let multi = multisig(&[key(1), key(2)]);
        let mut witness_v2 = vec![0x52, 0x20];
        witness_v2.extend_from_slice(&[0x01; 32]);
        let cases = [
            (ScriptBuf::new_p2pk(&key(1)), OutputType::P2pk),
            (ScriptBuf::new_p2pk(&uncompressed(1)), OutputType::P2pk),
            (
                ScriptBuf::new_p2pkh(&key(1).pubkey_hash()),
                OutputType::P2pkh,
            ),
            (ScriptBuf::new_p2sh(&multi.script_hash()), OutputType::P2sh),
            (
                ScriptBuf::new_p2wpkh(&key(1).wpubkey_hash().unwrap()),
                OutputType::P2wpkh,
            ),
            (
                ScriptBuf::new_p2wsh(&multi.wscript_hash()),
                OutputType::P2wsh,
            ),
            (p2tr(&key(1)), OutputType::P2tr),
            (
                ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
                OutputType::P2a,
            ),
            (multi.clone(), OutputType::BareMultisig),
            (
                ScriptBuf::from_bytes(witness_v2),
                OutputType::WitnessUnknown,
            ),
            (ScriptBuf::from_bytes(vec![0x51]), OutputType::NonStandard),
        ];
        for (spk, output_type) in cases {
            assert_eq!(OutputType::of(&spk), output_type);
        }
    }

    #[test]
    fn output_type_bytes_are_stable() {
        for (output_type, byte) in TYPES {
            assert_eq!(output_type as u8, byte);
            assert_eq!(OutputType::from_u8(byte), Some(output_type));
        }
        assert_eq!(OutputType::from_u8(10), None);
        assert_eq!(OutputType::from_u8(u8::MAX), None);
    }

    #[test]
    fn key_exposed_output_types() {
        let exposed = [OutputType::P2pk, OutputType::P2tr, OutputType::BareMultisig];
        for (output_type, _) in TYPES {
            assert_eq!(output_type.is_key_exposed(), exposed.contains(&output_type));
        }
    }

    #[test]
    fn unspendable_outputs() {
        assert!(is_unspendable(&ScriptBuf::new_op_return([0u8; 4])));
        assert!(is_unspendable(&ScriptBuf::from_bytes(vec![0x51; 10_001])));
        assert!(!is_unspendable(&ScriptBuf::from_bytes(vec![0x51; 10_000])));
        assert!(!is_unspendable(&ScriptBuf::new_p2pk(&key(1))));
    }

    #[test]
    fn pubkey_hash_types_share_a_key() {
        let p2pkh = ScriptBuf::new_p2pkh(&key(1).pubkey_hash());
        let p2wpkh = ScriptBuf::new_p2wpkh(&key(1).wpubkey_hash().unwrap());
        assert_eq!(script_key(&p2pkh), hash(&key(1)));
        assert_eq!(script_key(&p2wpkh), hash(&key(1)));
        assert_ne!(
            script_key(&p2pkh),
            script_key(&ScriptBuf::new_p2pkh(&key(2).pubkey_hash()))
        );
    }

    #[test]
    fn other_scripts_key_on_their_hash() {
        let p2sh = ScriptBuf::new_p2sh(&multisig(&[key(1)]).script_hash());
        let sha = sha256::Hash::hash(p2sh.as_bytes()).to_byte_array();
        assert_eq!(script_key(&p2sh).as_slice(), &sha[..20]);
    }

    #[test]
    fn output_shows_its_keys() {
        assert_eq!(
            output_keys(&ScriptBuf::new_p2pk(&key(1))),
            vec![hash(&key(1))]
        );
        assert_eq!(
            output_keys(&ScriptBuf::new_p2pk(&uncompressed(1))),
            vec![hash(&uncompressed(1))]
        );
        assert_eq!(
            output_keys(&multisig(&[key(1), key(2)])),
            vec![hash(&key(1)), hash(&key(2))]
        );
        assert!(output_keys(&p2tr(&key(1))).is_empty());
    }

    #[test]
    fn p2pkh_spend_reveals_its_key() {
        let script_sig = Builder::new()
            .push_slice(DUMMY_SIG)
            .push_key(&uncompressed(1))
            .into_script();
        assert_eq!(
            revealed_keys(&input(script_sig, &[])),
            vec![hash(&uncompressed(1))]
        );
    }

    #[test]
    fn p2wpkh_spend_reveals_its_key() {
        let witness = [DUMMY_SIG.to_vec(), key(1).to_bytes()];
        assert_eq!(
            revealed_keys(&input(ScriptBuf::new(), &witness)),
            vec![hash(&key(1))]
        );
    }

    #[test]
    fn p2sh_p2wpkh_spend_reveals_its_key() {
        let redeem = ScriptBuf::new_p2wpkh(&key(1).wpubkey_hash().unwrap());
        let script_sig = Builder::new()
            .push_slice(push(redeem.as_bytes()))
            .into_script();
        let witness = [DUMMY_SIG.to_vec(), key(1).to_bytes()];
        assert_eq!(
            revealed_keys(&input(script_sig, &witness)),
            vec![hash(&key(1))]
        );
    }

    #[test]
    fn p2sh_multisig_spend_reveals_its_keys() {
        let redeem = multisig(&[key(1), key(2)]);
        let script_sig = Builder::new()
            .push_int(0)
            .push_slice(DUMMY_SIG)
            .push_slice(push(redeem.as_bytes()))
            .into_script();
        assert_eq!(
            revealed_keys(&input(script_sig, &[])),
            vec![hash(&key(1)), hash(&key(2))]
        );
    }

    #[test]
    fn p2wsh_multisig_spend_reveals_its_keys() {
        let witness_script = multisig(&[key(1), key(2)]);
        let witness = [vec![], DUMMY_SIG.to_vec(), witness_script.to_bytes()];
        assert_eq!(
            revealed_keys(&input(ScriptBuf::new(), &witness)),
            vec![hash(&key(1)), hash(&key(2))]
        );
    }

    #[test]
    fn spend_without_key_reveals_nothing() {
        let script_sig = Builder::new().push_slice(DUMMY_SIG).into_script();
        assert!(revealed_keys(&input(script_sig, &[])).is_empty());
        assert!(revealed_keys(&input(ScriptBuf::new(), &[DUMMY_SIG.to_vec()])).is_empty());
    }

    /// What applying the spend reveals, knowing the spent output: the keys
    /// the input shows, and the key of the spent coin if it was hidden.
    fn prevout_keys(spk: &ScriptBuf, txin: &TxIn) -> Vec<ScriptKey> {
        let mut keys = revealed_keys(txin);
        if !OutputType::of(spk).is_key_exposed() {
            keys.push(script_key(spk));
        }
        keys
    }

    #[test]
    fn input_keys_cover_prevout_keys() {
        let sig = DUMMY_SIG.to_vec();
        let p2wpkh_redeem = ScriptBuf::new_p2wpkh(&key(4).wpubkey_hash().unwrap());
        let p2sh_multisig = multisig(&[key(5), key(6)]);
        let p2wsh_multisig = multisig(&[key(7), key(8)]);
        let nested_multisig = multisig(&[key(9), key(10)]);
        let nested_redeem = nested_multisig.to_p2wsh();
        let hashlock = Builder::new()
            .push_opcode(OP_SHA256)
            .push_slice(sha256::Hash::hash(b"secret").to_byte_array())
            .push_opcode(OP_EQUAL)
            .into_script();
        let multisig_sig = |redeem: &ScriptBuf| {
            Builder::new()
                .push_int(0)
                .push_slice(push(&sig))
                .push_slice(push(&sig))
                .push_slice(push(redeem.as_bytes()))
                .into_script()
        };
        let cases = [
            (
                ScriptBuf::new_p2pkh(&key(1).pubkey_hash()),
                input(
                    Builder::new()
                        .push_slice(push(&sig))
                        .push_key(&key(1))
                        .into_script(),
                    &[],
                ),
            ),
            (
                ScriptBuf::new_p2pkh(&uncompressed(2).pubkey_hash()),
                input(
                    Builder::new()
                        .push_slice(push(&sig))
                        .push_key(&uncompressed(2))
                        .into_script(),
                    &[],
                ),
            ),
            (
                ScriptBuf::new_p2wpkh(&key(3).wpubkey_hash().unwrap()),
                input(ScriptBuf::new(), &[sig.clone(), key(3).to_bytes()]),
            ),
            (
                p2wpkh_redeem.to_p2sh(),
                input(
                    Builder::new()
                        .push_slice(push(p2wpkh_redeem.as_bytes()))
                        .into_script(),
                    &[sig.clone(), key(4).to_bytes()],
                ),
            ),
            (
                p2sh_multisig.to_p2sh(),
                input(multisig_sig(&p2sh_multisig), &[]),
            ),
            (
                p2wsh_multisig.to_p2wsh(),
                input(
                    ScriptBuf::new(),
                    &[vec![], sig.clone(), sig.clone(), p2wsh_multisig.to_bytes()],
                ),
            ),
            (
                nested_redeem.to_p2sh(),
                input(
                    Builder::new()
                        .push_slice(push(nested_redeem.as_bytes()))
                        .into_script(),
                    &[vec![], sig.clone(), sig.clone(), nested_multisig.to_bytes()],
                ),
            ),
            (
                hashlock.to_p2wsh(),
                input(ScriptBuf::new(), &[b"secret".to_vec(), hashlock.to_bytes()]),
            ),
            (
                hashlock.to_p2sh(),
                input(
                    Builder::new()
                        .push_slice(b"secret")
                        .push_slice(push(hashlock.as_bytes()))
                        .into_script(),
                    &[],
                ),
            ),
            (
                ScriptBuf::new_p2pk(&key(11)),
                input(Builder::new().push_slice(push(&sig)).into_script(), &[]),
            ),
            (p2tr(&key(12)), input(ScriptBuf::new(), &[vec![0x01; 64]])),
            (
                multisig(&[key(13), key(14)]),
                input(
                    Builder::new()
                        .push_int(0)
                        .push_slice(push(&sig))
                        .into_script(),
                    &[],
                ),
            ),
        ];
        for (spk, txin) in cases {
            let from_input = spend_keys(&txin);
            for key in prevout_keys(&spk, &txin) {
                assert!(from_input.contains(&key), "{spk} misses {key:?}");
            }
        }
    }
}
