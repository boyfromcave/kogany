#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Generate testdata/pqready/pqready_spend_vectors.json with the C++ line's test framework.

  gen_pqready_spend_vectors.py --ycash6 DIR --rev COMMIT [--chain FILE] [--out FILE]

kogany verifies post-quantum signatures and never makes one (crates/kogany-pq is verify-only), so
a signed TX_PQPKH spend for the PQREADY epoch has to come from a signer outside this tree. This
script uses ycash6's: `qa/rpc-tests/test_framework` (`pq.py`: SLH-DSA-SHA2-128s in pure Python and
FN-DSA-512 through the tree's vendored PQClean C; `script.py`: the framework's ZIP-243
`SignatureHash`), the code ycash6's own `pqready_then_vault.py` signs its spends with. DIR is a
ycash6 tree with the PQREADY slot (a checkout, or `git archive <rev> qa/rpc-tests/test_framework
src/crypto/pq | tar -x -C DIR`); nothing is written into it (the Falcon signer is built in a
temporary directory with $CC).

The keys are keys 0 (SLH-DSA) and 2 (Falcon) of the pinned testdata/yellowback/pq_vectors.json,
regenerated from their seeds and compared. The funding transaction spends the first coinbase
(P2SH(OP_TRUE)) of the recorded regtest chain, testdata/pqready/pqready_regtest_chain.json (which
kogany_regtest_pq_spends_in_the_pqready_epoch records with KOGANY_PQREADY_RECORD=1 and replays on
every run), and pays one TX_PQPKH output per scheme. Each output is then spent three times, signed for
the Ycash Canopy, the PQREADY and the Vault branch ID; the 32-byte sighash of each is recorded
beside the transaction. SLH-DSA signs deterministically and Falcon's signing entropy is derived
from the label, so the output is reproducible.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BRANCHES = (("canopy", 0x19bd2d2f), ("pqready", 0x50515231), ("vault", 0x6d5b7a31))
KEYS = ((1, 0), (2, 2))      # (scheme, index into pq_vectors.json keys)
COIN = 100_000_000
FEE = 10_000
OP_TRUE = b"\x51"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--ycash6", required=True, help="a ycash6 tree with the PQREADY slot")
    ap.add_argument("--rev", required=True, help="the ycash6 commit DIR holds (recorded in the file)")
    ap.add_argument("--chain", default=os.path.join(HERE, "pqready_regtest_chain.json"),
                    help="the recorded regtest chain whose first coinbase funds the spends")
    ap.add_argument("--out", default=os.path.join(HERE, "pqready_spend_vectors.json"))
    args = ap.parse_args()

    sys.path.insert(0, os.path.join(args.ycash6, "qa", "rpc-tests"))
    from test_framework import pq
    from test_framework import vault as v
    from test_framework.yellowback_model import hash160

    with open(os.path.join(HERE, "..", "yellowback", "pq_vectors.json"), encoding="utf-8") as f:
        pinned = json.load(f)["keys"]
    pq.falcon_set_build_dir(tempfile.mkdtemp(prefix="pqready-falcon-"))

    p2sh_true = b"\xa9\x14" + hash160(OP_TRUE) + b"\x87"
    with open(args.chain, encoding="utf-8") as f:
        coinbase = json.load(f)["coinbase"]
    cb_txid, cb_vout, cb_value = coinbase["txid"], int(coinbase["vout"]), int(coinbase["value"])

    keys = []
    for scheme, index in KEYS:
        vector = pinned[index]
        assert vector["scheme"] == scheme
        pk, sk = pq.keygen(scheme, bytes.fromhex(vector["seed"]))
        assert pk.hex() == vector["pk"], "key %d: the regenerated public key is the vector's" % index
        spk = pq.pqpkh_script_of(scheme, pk)
        assert spk[1:33].hex() == vector["keyhash"]
        keys.append((scheme, index, pk, sk, spk))

    funding = v.make_tx([(cb_txid, cb_vout, v.SEQUENCE_FINAL)],
                        [(COIN, spk) for _, _, _, _, spk in keys] + [(cb_value - len(keys) * COIN - FEE, p2sh_true)])
    funding.vin[0].scriptSig = b"\x01" + OP_TRUE
    funding.rehash()

    spends = []
    for n, (scheme, index, pk, sk, spk) in enumerate(keys):
        for name, branch in BRANCHES:
            tx = v.make_tx([(funding.hash, n, v.SEQUENCE_FINAL)], [(COIN - FEE, p2sh_true)])
            msg = pq.pq_sighash(tx, 0, spk, COIN, branch)
            if scheme == pq.SCHEME_SLH_DSA_SHA2_128S:
                sig = pq.slh_sign(sk, msg, processes=4)
            else:
                label = b"kogany-pqready-spend-vectors-1 falcon " + name.encode()
                entropy = hashlib.shake_256(label).digest(pq.FALCON_SIGN_ENTROPY_BYTES)
                sig = pq.falcon_sign(sk, msg, entropy)
            assert pq.verify(scheme, pk, sig, msg)
            tx.vin[0].scriptSig = pq.pq_scriptsig(pk, bytes(sig) + bytes([pq.SIGHASH_ALL]))
            tx.rehash()
            spends.append({
                "scheme": scheme,
                "key": index,
                "branch": name,
                "nIn": 0,
                "amount": COIN,
                "scriptPubKey": spk.hex(),
                "sighash": bytes(msg).hex(),
                "txid": tx.hash,
                "tx": v.tx_hex(tx),
            })

    doc = {
        "format": "kogany-pqready-spend-vectors-1",
        "comment": "TX_PQPKH spends signed for the Ycash Canopy, the PQREADY and the Vault branch ID by ycash6's "
                   "test framework (qa/rpc-tests/test_framework: pq.py, script.py SignatureHash). Generated by "
                   "testdata/pqready/gen_pqready_spend_vectors.py; do not edit. 'sighash' is the 32-byte ZIP-243 "
                   "SIGHASH_ALL digest in memory order, as the framework computed it. 'txid' is in display order.",
        "source": "boyfromcave/ycash6 @ %s (pq/slot)" % args.rev,
        "branchIds": {name: "%08x" % branch for name, branch in BRANCHES},
        "coinbase": {"txid": cb_txid, "vout": cb_vout, "value": cb_value},
        "funding": {"txid": funding.hash, "tx": v.tx_hex(funding)},
        "spends": spends,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print("wrote %s: funding %s, %d spends" % (args.out, funding.hash, len(spends)))


if __name__ == "__main__":
    main()
