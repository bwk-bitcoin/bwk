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
const MAX_SCRIPT_SIZE: usize = 10_000;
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

/// Keys of the public keys a spend reveals: every scriptSig push and witness
/// item that parses as a public key, plus the keys pushed by the redeem or
/// witness script, which is the last item.
pub fn revealed_keys(txin: &TxIn) -> Vec<ScriptKey> {
    let witness: Vec<&[u8]> = txin.witness.iter().collect();
    let mut keys = stack_keys(&pushes(&txin.script_sig));
    keys.extend(stack_keys(&witness));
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
