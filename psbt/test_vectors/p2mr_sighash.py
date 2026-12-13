#!/usr/bin/env python3
"""Compute the P2MR leaf signature message vectors of psbt/src/p2mr.rs.

An implementation of the BIP-341 signature message with the BIP-342 extension,
apart from rust-bitcoin, using hashlib only. key_version is 0x00 for a BIP-340
key and 0x03 for a SHRINCS key.
"""

import hashlib
import struct

def sha256(b): return hashlib.sha256(b).digest()
def tagged(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)
def ser_string(b):
    assert len(b) < 0xfd
    return bytes([len(b)]) + b

# Transaction
version = 2
locktime = 0
txins = [(bytes([1]) * 32, 0, 0xfffffffd), (bytes([2]) * 32, 1, 0xffffffff)]
root = bytes([9]) * 32
spk = bytes([0x52, 0x20]) + root  # P2MR: OP_2 <32-byte merkle root>
prevouts = [(100_000, spk), (200_000, spk)]
outputs = [(150_000, bytes([0x00, 0x14]) + bytes([7]) * 20), (140_000, spk)]

def ser_out(amount, script): return struct.pack('<q', amount) + ser_string(script)

leaf_script = bytes([0x51])
leaf_hash = tagged("TapLeaf", bytes([0xc0]) + ser_string(leaf_script))

def sigmsg(hash_type, input_index, annex, key_version, codesep=0xffffffff):
    out_type = hash_type & 3
    acp = hash_type & 0x80
    m = bytes([0x00, hash_type])  # epoch, hash_type
    m += struct.pack('<i', version) + struct.pack('<I', locktime)
    if not acp:
        m += sha256(b''.join(txid + struct.pack('<I', vout) for txid, vout, _ in txins))
        m += sha256(b''.join(struct.pack('<q', a) for a, _ in prevouts))
        m += sha256(b''.join(ser_string(s) for _, s in prevouts))
        m += sha256(b''.join(struct.pack('<I', seq) for _, _, seq in txins))
    if out_type not in (2, 3):
        m += sha256(b''.join(ser_out(a, s) for a, s in outputs))
    spend_type = 2 * 1 + (1 if annex is not None else 0)
    m += bytes([spend_type])
    if acp:
        txid, vout, seq = txins[input_index]
        a, s = prevouts[input_index]
        m += txid + struct.pack('<I', vout) + struct.pack('<q', a) + ser_string(s) + struct.pack('<I', seq)
    else:
        m += struct.pack('<I', input_index)
    if annex is not None:
        m += sha256(ser_string(annex))
    if out_type == 3:
        m += sha256(ser_out(*outputs[input_index]))
    m += leaf_hash + bytes([key_version]) + struct.pack('<I', codesep)
    return tagged("TapSighash", m)

print("leaf_hash", leaf_hash.hex())
for name, ht, idx, annex, kv in [
    ("default_bip340", 0x00, 1, None, 0x00),
    ("default_shrincs", 0x00, 1, None, 0x03),
    ("all_acp_shrincs", 0x81, 0, None, 0x03),
    ("single_annex_shrincs", 0x03, 1, bytes([0x50, 0x01]), 0x03),
]:
    print(name, sigmsg(ht, idx, annex, kv).hex())
