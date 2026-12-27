#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""The post-quantum coinbase rule on one regtest chain given to a ycashd and a koganyd.

    python crates/kogany-rpc/qa/pq_coinbase_mixed.py --koganyd <koganyd, the --features ycash build> \\
        --ycashd <ycashd> --ycash6-qa <ycash6 tree>/qa/rpc-tests [--workdir DIR] [--port-base N] \\
        [--record FILE]

Regtest with the forced-shielding rule on (ycashd `-regtestshieldcoinbase`, kogany
`regtest_shield_coinbase`): PQREADY at 190, Vault at 200, step 1 of the coinbase rule at 205,
step 2 at 215, and the Falcon height at 217, so FN-DSA-512 is a registered scheme that is not
active through the grace period and the first two blocks of step 2. Three nodes, none of them
peered; every block and every transaction is given to each node through its own RPC and the
answers are compared:

    ycashd   the C++ line: both step heights
    koganyd  the Rust line: both step heights, a post-quantum `mining.miner_address`
    builder  a second ycashd with step 1 only: it never enforces step 2, so its
             `getblocktemplate` and `getcoinbasetemplatefor` build the blocks the other two must
             refuse from 215

What is asked of both lines, in order:

    before 205   a post-quantum coinbase is mined (before PQREADY too: any script is a coinbase
                 output), an FN-DSA-512 one and one with a post-quantum and a legacy output (a
                 mixed-output coinbase) among them; a mature post-quantum coinbase spent to a
                 transparent output is refused, and so is a legacy one
    step 1       a reorg across the step 1 height on both nodes: the signed post-quantum
                 coinbase spend held for the step 1 block leaves both mempools when the tip
                 goes one block back, is refused there, and is taken again when the tip returns
    205 .. 214   legacy, Sapling and post-quantum coinbase blocks are accepted, the
                 post-quantum one solved from koganyd's own `getblocktemplate`; the signed spend
                 of the post-quantum coinbase to a transparent output is accepted and mined; the
                 legacy spend, and one spending a legacy and a post-quantum coinbase together,
                 are refused, in the mempool and inside a block; the mixed-output coinbase is
                 judged per output (its post-quantum output is spent, its legacy output is
                 refused); an immature post-quantum coinbase spend is refused; a coinbase paying
                 value to FN-DSA-512 (not active) is refused, one with a zero-value output to it
                 is accepted; the post-quantum shape with OP_3 or OP_0 for its scheme (no
                 registered scheme) is accepted with value; an undecryptable Sapling output beside
                 an FN-DSA-512 output is refused under the decryption rule on both lines
    from 215     blocks whose coinbase pays a P2PKH, a P2SH or a P2PK script, a post-quantum
                 shape that is not eligible (an unregistered scheme, a 31-byte hash, a trailing
                 byte, a PUSHDATA1 push), or a legacy output beside a post-quantum one, or has a
                 Sapling output, are refused with one reason on both lines; so is FN-DSA-512;
                 coinbases that break two rules at once are refused on both lines with the same
                 reason, the one the contract's order (or ycashd's check order) names first (a
                 Sapling output beside an FN-DSA-512 one, an undecryptable one beside it); the legacy coinbase mined long before is accepted
                 into both mempools while the next block is the step 2 block, a reorg across the
                 step 2 height takes it out and puts it back on both nodes, and it is mined in
                 the step 2 block; a block from ycashd's own template is accepted by koganyd; a
                 coinbase with zero-value legacy and data outputs is accepted; from the Falcon
                 height an FN-DSA-512 coinbase is accepted
    restart      each node, restarted with another step 2 height, refuses to start (the
                 changed-heights guard), and starts again on its tip with the old one
    second chain the Falcon height inside the grace period (208): FN-DSA-512 refused below it
                 and accepted from it in the grace period (alone and beside a legacy output), and
                 at step 2 with Falcon active a legacy or Sapling output beside an FN-DSA-512 one
                 refused under the step 2 rules (`--no-second-schedule` leaves it out)

At each stage `getcoinbasetemplatefor` is asked on both lines and its `pqcoinbase` object, its
refusals and the coinbase it builds must be equal.

The post-quantum coinbase is spent with an SLH-DSA key the script holds (ycash6's pure-Python
signer, imported read-only with the block solver and the transaction types); ycashd's wallet
signs the legacy spends. Every answer is recorded (`--record`, JSON). The exit status is 1 when
the two lines gave a different verdict or reason anywhere, or ended on different tips.

It needs a ycashd with the rule and its review fixes (`bad-cb-pq-scheme-inactive`, the
changed-heights guard). The mixed tier (.github/workflows/kogany-mixed.yml) has a step for it
that is off until the tier's ycash6 pin (`YCASH6_REV`) is such a commit; until then it is run
by hand. `--no-restart-guard` leaves the restart leg out (a ycashd without the guard).
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from io import BytesIO

sys.dont_write_bytecode = True  # ycash6's test framework is imported from another tree: leave it untouched
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', 'testdata', 'mixed-shapes'))
import kogany_mines as km  # noqa: E402
import record as r1  # noqa: E402

AWARE = '-i-am-aware-zcashd-will-be-replaced-by-zebrad-and-zallet-in-2025'
PQREADY_BRANCH, VAULT_BRANCH = '50515231', '6d5b7a31'
PQREADY, VAULT, STEP1, STEP2 = 190, 200, 205, 215
FALCON = STEP2 + 2                    # FN-DSA-512 is registered and not active below this height
FALCON_IN_GRACE = STEP1 + 3           # the second schedule's Falcon height, inside the grace period
PQ_COINBASE_HEIGHTS = (101, 102)      # mature at step 1, mined before PQREADY
MIXED_COINBASE_HEIGHT = 103           # a post-quantum and a legacy output in one coinbase
FEE = 100000
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'
PREMATURE = 'bad-txns-premature-spend-of-coinbase'
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
SHIELDED_OUT = 'bad-cb-pq-only-shielded-output'
SCHEME_INACTIVE = 'bad-cb-pq-scheme-inactive'
HEIGHTS_CHANGED = 'The heights of the post-quantum coinbase rule have changed'
UNDECRYPTABLE = 'bad-cb-output-desc-invalid-ct'
ACCEPT, REFUSE = 'accept', 'refuse'


def kogany_toml(workdir, p2p, rpc, v2, miner, step2=STEP2, falcon=FALCON, params=None):
    root = os.path.join(workdir, 'kogany')
    # koganyd builds a Sapling coinbase only with ycashd's sapling-output.params (mining.sapling_output_params).
    mining_params = '' if params is None else 'sapling_output_params = "%s"\n' % params
    heights = '\n'.join(['%s = 1' % k for k in km.ACTIVATION_KEYS]
                        + ['PQReady = %d' % PQREADY, 'Vault = %d' % VAULT, 'pq_falcon_height = %d' % falcon,
                           'pq_coinbase_step1_height = %d' % STEP1, 'pq_coinbase_step2_height = %d' % step2])
    return '''[network]
listen_addr = "127.0.0.1:{p2p}"
initial_testnet_peers = []
p2p_stack = "legacy"
cache_dir = "{root}/network"
identity_dir = "{root}/identity"

[network.network]
regtest = true

[network.network.params]
regtest_shield_coinbase = true

[network.network.params.activation_heights]
{heights}

[network.zakura]
listen_addr = "127.0.0.1:{v2}"

[rpc]
listen_addr = "127.0.0.1:{rpc}"
enable_cookie_auth = false
cookie_dir = "{root}/rpc"

[state]
cache_dir = "{root}/state"
ephemeral = false

[mempool]
debug_enable_at_height = 0

[mining]
internal_miner = false
miner_address = "{miner}"
{mining_params}
[tracing]
use_color = false
filter = "info"
'''.format(p2p=p2p, rpc=rpc, v2=v2, root=root, heights=heights, miner=miner, mining_params=mining_params)


def start_ycashd(binary, workdir, name, port, rpcport, step2, falcon=FALCON):
    """`step2`: the node's step 2 height, or a false value for a node with step 1 only."""
    datadir = os.path.join(workdir, name)
    os.makedirs(datadir, exist_ok=True)
    with open(os.path.join(datadir, 'ycash.conf'), 'w') as f:
        f.write('regtest=1\nshowmetrics=0\nrpcuser=u\nrpcpassword=p\nport=%d\nrpcport=%d\n'
                'listenonion=0\n' % (port, rpcport))
    args = [binary, '-datadir=' + datadir, '-discover=0', '-listen=0', '-connect=0', '-txindex',
            '-experimentalfeatures', AWARE, '-pqfalconheight=%d' % falcon, '-regtestshieldcoinbase',
            '-pqcoinbaseheight=%d' % STEP1]
    args += ['-nuparams=%s:1' % b for b in r1.NUPARAMS]
    args += ['-nuparams=%s:%d' % (PQREADY_BRANCH, PQREADY), '-nuparams=%s:%d' % (VAULT_BRANCH, VAULT)]
    if step2:
        args.append('-pqcoinbaseonlyheight=%d' % step2)
    log = open(os.path.join(workdir, name + '.out'), 'a')
    return subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT), args


def reason_of(text):
    """The reject reason in an RPC answer or error text: the first `bad-...` word, else the text."""
    for word in str(text).replace('(', ' ').replace(')', ' ').replace(':', ' ').replace(',', ' ').split():
        if word.startswith('bad-') or word.startswith('pq-coinbase-') or word.startswith('cb-'):
            return word
    return str(text)


class Mixed:
    def __init__(self, args, fw, falcon=FALCON, port_base=None, workdir=None):
        self.args, self.fw, self.falcon = args, fw, falcon
        self.port_base = args.port_base if port_base is None else port_base
        self.workdir = workdir
        self.rec = {'schedule': {'pqready': PQREADY, 'vault': VAULT, 'step1': STEP1, 'step2': STEP2,
                                 'falcon': falcon},
                    'rows': [], 'disagreements': [], 'text_differences': []}
        self.procs = []

    # ---------------------------------------------------------------- recording

    def row(self, stage, what, expected, cxx, kog, compare='verdict'):
        """One question asked of both lines. `cxx` and `kog` are (verdict, reason, text)."""
        row = {'stage': stage, 'what': what, 'expected': expected,
               'ycashd': list(cxx), 'koganyd': list(kog)}
        ok = cxx[0] == kog[0] == expected[0]
        if ok and len(expected) > 1 and expected[1] is not None:
            ok = cxx[1] == kog[1] == expected[1]
        elif ok:
            ok = cxx[1] == kog[1] or compare == 'verdict'
        row['agree'] = ok
        self.rec['rows'].append(row)
        mark = 'ok ' if ok else 'DISAGREEMENT'
        print('  %-12s %-8s %s' % (mark, expected[0], what))
        if not ok or cxx[2] != kog[2]:
            print('               ycashd  %s: %s' % (cxx[0], cxx[2]))
            print('               koganyd %s: %s' % (kog[0], kog[2]))
        if not ok:
            self.rec['disagreements'].append(row)
        elif cxx[2] != kog[2] and expected[0] == REFUSE:
            self.rec['text_differences'].append({'stage': stage, 'what': what, 'ycashd': cxx[2], 'koganyd': kog[2]})
        return ok

    # ---------------------------------------------------------------- the nodes

    def start(self):
        a, pb, wd = self.args, self.port_base, self.workdir
        proc, argv = start_ycashd(a.ycashd, wd, 'ycashd', pb + 1, pb + 2, STEP2, self.falcon)
        self.procs.append(proc)
        self.rec['ycashd_args'] = argv[1:]
        self.y = r1.Node('ycashd', pb + 2)
        proc, _ = start_ycashd(a.ycashd, wd, 'builder', pb + 3, pb + 4, False, self.falcon)
        self.procs.append(proc)
        self.b = r1.Node('builder', pb + 4)
        for node in (self.y, self.b):
            r1.wait(lambda: node.ok('getblockcount') == 0, node.name)
        toml = kogany_toml(wd, pb + 5, pb + 6, pb + 7, self.k_address, falcon=self.falcon,
                           params=a.sapling_output_params)
        self.rec['koganyd_toml'] = toml
        self.k = km.Node('koganyd', pb + 6)
        proc = km.start_zakurad(a.koganyd, wd, toml, False)
        self.procs.append(proc)
        km.wait_up(self.k, proc, 'koganyd')

    def stop(self):
        for node, proc in reversed(list(zip((self.y, self.b, self.k), self.procs))):
            try:
                node.call('stop')
            except Exception:  # noqa: BLE001 (a node that is already gone)
                pass
        deadline = time.time() + 90
        for proc in self.procs:
            while proc.poll() is None and time.time() < deadline:
                time.sleep(0.5)
            r1.stop(proc)

    def tips(self):
        return {n.name: n.ok('getbestblockhash') for n in (self.y, self.k)}

    def height(self):
        return self.y.ok('getblockcount')

    def give_block(self, block_hex, nodes):
        """`submitblock` on each node: {name: (verdict, reason, text)}; the verdict is read off the tip."""
        out = {}
        for node in nodes:
            before = node.ok('getbestblockhash')
            result, error = node.call('submitblock', block_hex)
            text = result if error is None else 'error: %s' % (error,)
            deadline = time.time() + 20
            moved = False
            while time.time() < deadline:
                moved = node.ok('getbestblockhash') != before
                if moved or text is not None:
                    break
                time.sleep(0.2)
            if text is None and not moved:        # accepted, the tip follows a moment later
                r1.wait(lambda: node.ok('getbestblockhash') != before, node.name + ' takes the block', 30)
                moved = True
            moved = moved or node.ok('getbestblockhash') != before
            out[node.name] = (ACCEPT if moved else REFUSE, None if moved else reason_of(text), text)
        return out

    def generate(self, n):
        """`n` blocks from ycashd's own miner (a legacy coinbase), given to the other two nodes."""
        for bh in self.y.ok('generate', n):
            raw = self.y.ok('getblock', bh, 0)
            for node in (self.k, self.b):
                answer = node.ok('submitblock', raw)
                km.check(answer is None, '%s refused ycashd\'s block %s: %r' % (node.name, bh, answer))
        self.settle()

    def settle(self):
        want = self.y.ok('getbestblockhash')
        for node in (self.k, self.b):
            r1.wait(lambda: node.ok('getbestblockhash') == want, node.name + ' at ycashd\'s tip', 60)

    def mine_to(self, height):
        n = height - self.height()
        assert n >= 0, (height, self.height())
        while n > 0:
            self.generate(min(n, 20))
            n -= min(n, 20)

    # ---------------------------------------------------------------- blocks

    def block_from(self, gbt, coinbase_hex, txs=None):
        """A solved block: `gbt`'s header fields (a ycashd template) and transactions, and `coinbase_hex`."""
        fw = self.fw
        block = fw.CBlock()
        block.nVersion = gbt['version']
        block.hashPrevBlock = int(gbt['previousblockhash'], 16)
        block.hashFinalSaplingRoot = block.hashBlockCommitments = int(gbt['finalsaplingroothash'], 16)
        block.nTime = gbt['curtime']
        block.nBits = int(gbt['bits'], 16)
        for h in [coinbase_hex] + (txs if txs is not None else [t['data'] for t in gbt['transactions']]):
            tx = fw.CTransaction()
            tx.deserialize(BytesIO(bytes.fromhex(h)))
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block.serialize().hex()

    def repaid(self, coinbase_hex, script):
        """`coinbase_hex` with every output that carries value paying `script`."""
        tx = self.fw.CTransaction()
        tx.deserialize(BytesIO(bytes.fromhex(coinbase_hex)))
        for out in tx.vout:
            if out.nValue:
                out.scriptPubKey = bytes(script)
        tx.rehash()
        return tx.serialize().hex(), '%064x' % tx.sha256

    def builder_block(self, stage, label, coinbase, expected, source=None, txs=(), compare='reason'):
        """A block on the tip from the builder's template (or `source`'s, once the builder is left
        behind) with `coinbase(gbt)` as its coinbase and the transactions `txs`, given to ycashd and
        koganyd (and the builder when it built the block and both accepted it)."""
        source = source or self.b
        gbt = source.ok('getblocktemplate')
        block = self.block_from(gbt, coinbase(gbt), list(txs))
        answers = self.give_block(block, [self.y, self.k])
        self.row(stage, 'block %d: %s' % (gbt['height'], label), expected, answers['ycashd'], answers['koganyd'],
                 compare=compare)
        if answers['ycashd'][0] == ACCEPT and answers['koganyd'][0] == ACCEPT and source is self.b:
            self.give_block(block, [self.b])
            self.settle()
        return block, answers

    def two_rules(self, stage, label, coinbase, reason, source=None):
        """A block whose coinbase breaks two rules at once: both lines must refuse it with `reason`, the one
        the contract's order (or ycashd's check order) names first; each line's reason is also recorded
        (`two_rules` in the record)."""
        _, answers = self.builder_block(stage, label, coinbase, (REFUSE, reason), source=source, compare='reason')
        self.rec.setdefault('two_rules', []).append(
            {'stage': stage, 'what': label, 'expected': reason, 'ycashd': answers['ycashd'][1],
             'koganyd': answers['koganyd'][1], 'same_reason': answers['ycashd'][1] == answers['koganyd'][1]})
        print('               reasons: ycashd %s, koganyd %s' % (answers['ycashd'][1], answers['koganyd'][1]))

    def with_outputs(self, coinbase_hex, first, extra=()):
        """`coinbase_hex` with its value outputs replaced by `first` = [(share, script), ...] (shares of the
        coinbase's whole value, the last one takes the rest), then `extra` = [(zat, script), ...] appended."""
        fw = self.fw
        tx = fw.CTransaction()
        tx.deserialize(BytesIO(bytes.fromhex(coinbase_hex)))
        total = sum(o.nValue for o in tx.vout)
        kept = [o for o in tx.vout if not o.nValue]
        made, left = [], total
        for i, (share, script) in enumerate(first):
            value = left if i == len(first) - 1 else total * share // 100
            left -= value
            made.append(fw.CTxOut(value, bytes(script)))
        tx.vout = made + kept + [fw.CTxOut(zat, bytes(script)) for zat, script in extra]
        tx.rehash()
        return tx.serialize().hex(), '%064x' % tx.sha256

    def undecryptable(self, coinbase_hex):
        """`coinbase_hex` (a Sapling coinbase) with its first Sapling output's out_ciphertext changed, so the
        null outgoing viewing key no longer recovers the note (the Heartwood rule's
        `bad-cb-output-desc-invalid-ct`; its binding signature no longer holds either)."""
        tx = self.fw.CTransaction()
        tx.deserialize(BytesIO(bytes.fromhex(coinbase_hex)))
        assert tx.shieldedOutputs, 'a Sapling coinbase'
        out = tx.shieldedOutputs[0]
        out.outCiphertext = bytes(b ^ 0xff for b in out.outCiphertext)
        tx.rehash()
        return tx.serialize().hex()

    def reorg_across(self, stage, label, tx_hex, txid):
        """`tx_hex` is in both mempools and valid only from the next block's height on. Take the tip one
        block back on both nodes: the transaction leaves both mempools and is refused there. Put the tip
        back: both nodes take the transaction again."""
        nodes = (self.y, self.k)
        tip = self.y.ok('getbestblockhash')
        for node in nodes:
            km.check(txid in node.ok('getrawmempool'), '%s holds %s before the reorg' % (node.name, txid))
            node.ok('invalidateblock', tip)
        for node in nodes:
            r1.wait(lambda: node.ok('getbestblockhash') != tip, node.name + ' one block back', 60)
        left = []
        for node in nodes:
            deadline = time.time() + 60
            while txid in node.ok('getrawmempool') and time.time() < deadline:
                time.sleep(0.5)
            gone = txid not in node.ok('getrawmempool')
            left.append((ACCEPT if gone else REFUSE, None, 'left the mempool' if gone else 'still in the mempool'))
        self.row(stage, '%s: one block back, the spend leaves the mempool' % label, (ACCEPT,), left[0], left[1])
        self.give_tx(stage, '%s: one block back, the spend is refused' % label, tx_hex, (REFUSE, MUST_SHIELD))
        for node in nodes:
            node.ok('reconsiderblock', tip)
        for node in nodes:
            r1.wait(lambda: node.ok('getbestblockhash') == tip, node.name + ' back on the tip', 60)
        back = []
        for node in nodes:
            if txid in node.ok('getrawmempool'):
                back.append((ACCEPT, None, 'in the mempool'))
                continue
            result, error = node.call('sendrawtransaction', tx_hex)
            back.append((ACCEPT, None, result) if error is None
                        else (REFUSE, reason_of(error.get('message')), '%s: %s' % (error.get('code'), error.get('message'))))
        self.row(stage, '%s: the tip returns, the spend is taken again' % label, (ACCEPT,), back[0], back[1])

    def kogany_block(self, stage, label, want_txids=(), builder=True):
        """The next block solved from koganyd's own getblocktemplate, given to koganyd and ycashd, and to
        the builder unless the block is one its rules refuse."""
        deadline = time.time() + 60
        while True:
            t = self.k.ok('getblocktemplate')
            have = {x['hash'] for x in t['transactions']}
            if all(x in have for x in want_txids) or time.time() > deadline:
                break
            time.sleep(1)
        header, _ = km.solve(t, self.solver)
        block = km.block_hex(header, t)
        answers = self.give_block(block, [self.k, self.y])
        self.row(stage, 'block %d: %s' % (t['height'], label), (ACCEPT,), answers['ycashd'], answers['koganyd'])
        km.check(answers['ycashd'][0] == ACCEPT and answers['koganyd'][0] == ACCEPT,
                 'a block solved from koganyd\'s template was refused: %r' % (answers,))
        if builder:
            self.give_block(block, [self.b])
            self.settle()
        missing = [x for x in want_txids if x not in have]
        km.check(not missing, 'koganyd\'s template lacks %r' % (missing,))
        return t

    # ---------------------------------------------------------------- transactions

    def give_tx(self, stage, label, tx_hex, expected):
        answers = []
        for node in (self.y, self.k):
            result, error = node.call('sendrawtransaction', tx_hex)
            if error is None:
                answers.append((ACCEPT, None, result))
            else:
                answers.append((REFUSE, reason_of(error.get('message')), '%s: %s' % (error.get('code'), error.get('message'))))
        self.row(stage, label, expected, answers[0], answers[1], compare='reason')

    def legacy_coin(self, exclude=()):
        """A mature P2PKH coinbase output of ycashd's wallet: (txid, n, zat)."""
        for u in self.y.ok('listunspent', 101):
            if u.get('generated') and u['spendable'] and (u['txid'], u['vout']) not in exclude:
                if self.y.ok('validateaddress', u['address'])['scriptPubKey'].startswith('76a914'):
                    return u['txid'], u['vout'], int(u['amount'] * 100000000)
        raise km.Failure('no mature legacy coinbase in ycashd\'s wallet')

    def legacy_spend(self, coin):
        v = self.fw.v
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], [(coin[2] - FEE, self.to_spk)])
        signed = self.y.ok('signrawtransaction', v.tx_hex(tx))
        km.check(signed['complete'], 'ycashd\'s wallet signs its coinbase: %r' % (signed,))
        return signed['hex']

    def k1_spend(self, coins, extra=None):
        """The K1 coinbase outputs `coins` ((txid, n, zat)), and the wallet coin `extra`, to one transparent output."""
        v, pq = self.fw.v, self.fw.pq
        vin = [(c[0], c[1], v.SEQUENCE_FINAL) for c in coins] + ([(extra[0], extra[1], v.SEQUENCE_FINAL)] if extra else [])
        value = sum(c[2] for c in coins) + (extra[2] if extra else 0)
        tx = v.make_tx(vin, [(value - FEE, self.to_spk)])
        if extra:
            tx = v.tx_from_hex(self.y.ok('signrawtransaction', v.tx_hex(tx))['hex'])
        for i, c in enumerate(coins):
            pushes = pq.pq_sign_input(tx, i, self.k1_spk, c[2], int(VAULT_BRANCH, 16), self.k1, processes=self.args.sign_processes)
            tx.vin[i].scriptSig = pq.pq_scriptsig_from_pushes(pushes)
        tx.rehash()
        return v.tx_hex(tx), '%064x' % tx.sha256

    # ---------------------------------------------------------------- getcoinbasetemplatefor

    def coinbase_for(self, stage, address, kind, expected_step):
        """`getcoinbasetemplatefor(address)` over an empty block on both lines: the answers must be equal."""
        answers = []
        for node in (self.y, self.k):
            ref = {'previousblockhash': node.ok('getbestblockhash'), 'txids': []}
            result, error = node.call('getcoinbasetemplatefor', address, ref)
            answers.append((result, error))
        (yr, ye), (kr, ke) = answers
        what = 'getcoinbasetemplatefor(%s) at height %d' % (kind, self.height() + 1)
        if ye or ke:
            cxx = (REFUSE, (ye or {}).get('message'), '%s: %s' % ((ye or {}).get('code'), (ye or {}).get('message'))) if ye else (ACCEPT, None, 'built')
            kog = (REFUSE, (ke or {}).get('message'), '%s: %s' % ((ke or {}).get('code'), (ke or {}).get('message'))) if ke else (ACCEPT, None, 'built')
            self.row(stage, what, (REFUSE,), cxx, kog, compare='reason')
            return None
        fields = ('height', 'addresstype', 'amount', 'fund', 'fundrule', 'pqcoinbase')
        cxx = (ACCEPT, json.dumps({f: yr.get(f) for f in fields}, sort_keys=True, default=str), 'built')
        kog = (ACCEPT, json.dumps({f: kr.get(f) for f in fields}, sort_keys=True, default=str), 'built')
        if kind != 'sapling':                 # a Sapling output is randomized
            cxx = (ACCEPT, cxx[1] + ' data ' + yr['data'], 'built')
            kog = (ACCEPT, kog[1] + ' data ' + kr['data'], 'built')
        self.row(stage, what, (ACCEPT,), cxx, kog, compare='reason')
        for name, r in (('ycashd', yr), ('koganyd', kr)):
            got = r.get('pqcoinbase')
            want = {'step': expected_step, 'step1height': STEP1, 'step2height': STEP2}
            if got != want:
                self.rec['disagreements'].append({'stage': stage, 'what': what + ': pqcoinbase on ' + name,
                                                  'expected': want, 'got': got})
                print('  DISAGREEMENT pqcoinbase on %s: %r, expected %r' % (name, got, want))
        print('               pqcoinbase %s' % json.dumps(yr.get('pqcoinbase'), sort_keys=True))
        return yr

    # ---------------------------------------------------------------- the run

    def run(self):
        fw, v, pq = self.fw, self.fw.v, self.fw.pq
        self.workdir = self.workdir or self.args.workdir or tempfile.mkdtemp(prefix='pq-coinbase-mixed-')
        os.makedirs(self.workdir, exist_ok=True)
        self.solver = km.load_solver(self.args.ycash6_qa)
        self.k1 = v.pq_owner_secret('pq-coinbase-mixed-k1')
        self.k1_spk = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(self.k1)[32:64])
        # koganyd's miner address, and an FN-DSA-512 address nobody holds the key of
        self.k_address, self.k2_spk = regtest_pq_address()
        falcon_address, falcon_spk = regtest_pq_address(2)
        print('workdir %s' % self.workdir)
        self.start()
        y, k, b = self.y, self.k, self.b
        checked = y.ok('validateaddress', self.k_address)
        km.check(checked.get('isvalid') and checked.get('scriptPubKey') == bytes(self.k2_spk).hex(),
                 'ycashd reads koganyd\'s miner address: %r' % (checked,))

        legacy_address = y.ok('getnewaddress')
        self.to_spk = bytes.fromhex(y.ok('validateaddress', legacy_address)['scriptPubKey'])
        p2sh_address = y.ok('addmultisigaddress', 1, [legacy_address])
        sapling_address = y.ok('z_getnewaddress', 'sapling')
        p2pk = bytes([33, 2]) + bytes([0x44] * 32) + bytes([0xac])
        op_return = bytes([0x6a, 0x04, 1, 2, 3, 4])
        own = lambda gbt: gbt['coinbasetxn']['data']  # noqa: E731 (the template's own coinbase)

        # ---- before step 1 ----
        stage = 'before step 1'
        print('== %s' % stage)
        self.mine_to(PQ_COINBASE_HEIGHTS[0] - 1)
        k1_coins = []
        for h in PQ_COINBASE_HEIGHTS:
            made = {}

            def pq_coinbase(gbt, made=made):
                made['hex'], made['txid'] = self.repaid(gbt['coinbasetxn']['data'], self.k1_spk)
                return made['hex']
            self.builder_block(stage, 'a post-quantum coinbase before PQREADY', pq_coinbase, (ACCEPT,))
            cb = v.tx_from_hex(made['hex'])
            k1_coins.append((made['txid'], 0, cb.vout[0].nValue))
        km.check(self.height() == PQ_COINBASE_HEIGHTS[-1], 'both post-quantum coinbase blocks are in')
        # A mixed-output coinbase: half to the post-quantum key, the rest to a key of ycashd's wallet.
        made = {}

        def mixed_coinbase(gbt, made=made):
            made['hex'], made['txid'] = self.with_outputs(own(gbt), [(50, self.k1_spk), (50, self.to_spk)])
            return made['hex']
        self.builder_block(stage, 'a coinbase with a post-quantum and a legacy output', mixed_coinbase, (ACCEPT,))
        km.check(self.height() == MIXED_COINBASE_HEIGHT, 'the mixed-output coinbase block is in')
        cb = v.tx_from_hex(made['hex'])
        mixed_pq = (made['txid'], 0, cb.vout[0].nValue)
        mixed_legacy = (made['txid'], 1, cb.vout[1].nValue)
        # A registered scheme that is not active: below step 1 the coinbase is not examined.
        self.builder_block(stage, 'an FN-DSA-512 coinbase (not active) below step 1',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (ACCEPT,))
        self.mine_to(STEP1 - 2)            # the next block is the last one before step 1
        print('   signing the post-quantum coinbase spends (pure-Python SLH-DSA) ...')
        pq_spend, pq_spend_id = self.k1_spend([k1_coins[0]])
        legacy = self.legacy_coin()
        legacy_spend = self.legacy_spend(legacy)
        other = self.legacy_coin(exclude={(legacy[0], legacy[1])})
        both_spend, _ = self.k1_spend([k1_coins[1]], extra=other)
        mixed_pq_spend, mixed_pq_spend_id = self.k1_spend([mixed_pq])
        mixed_legacy_spend = self.legacy_spend(mixed_legacy)
        self.coinbase_for(stage, legacy_address, 'p2pkh', 0)
        self.coinbase_for(stage, self.k_address, 'pq', 0)
        self.coinbase_for(stage, falcon_address, 'pq (FN-DSA-512, not active)', 0)
        self.give_tx(stage, 'a mature post-quantum coinbase spent to a transparent output', pq_spend, (REFUSE, MUST_SHIELD))
        self.give_tx(stage, 'a mature legacy coinbase spent to a transparent output', legacy_spend, (REFUSE, MUST_SHIELD))
        self.give_tx(stage, 'the post-quantum output of the mixed-output coinbase', mixed_pq_spend, (REFUSE, MUST_SHIELD))
        self.give_tx(stage, 'the legacy output of the mixed-output coinbase', mixed_legacy_spend, (REFUSE, MUST_SHIELD))
        self.builder_block(stage, 'a block that carries the legacy coinbase spend', own, (REFUSE, MUST_SHIELD),
                           txs=[legacy_spend])
        for node in (y, k):
            result, error = node.call('getblocktemplate')
            self.rec.setdefault('getblocktemplate', []).append(
                {'stage': stage, 'node': node.name, 'error': error, 'pqcoinbase': (result or {}).get('pqcoinbase')})

        # ---- the grace period ----
        stage = 'grace period'
        print('== %s' % stage)
        self.generate(1)
        km.check(self.height() == STEP1 - 1, 'the next block is step 1')
        self.coinbase_for(stage, legacy_address, 'p2pkh', 1)
        self.coinbase_for(stage, p2sh_address, 'p2sh', 1)
        self.coinbase_for(stage, self.k_address, 'pq', 1)
        self.coinbase_for(stage, sapling_address, 'sapling', 1)
        self.coinbase_for(stage, falcon_address, 'pq (FN-DSA-512, not active)', 1)
        self.give_tx(stage, 'a mature legacy coinbase spent to a transparent output', legacy_spend, (REFUSE, MUST_SHIELD))
        self.give_tx(stage, 'a legacy and a post-quantum coinbase spent together to a transparent output', both_spend,
                     (REFUSE, MUST_SHIELD))
        self.give_tx(stage, 'the signed post-quantum coinbase spent to a transparent output', pq_spend, (ACCEPT,))
        self.reorg_across(stage, 'a reorg across step 1', pq_spend, pq_spend_id)
        # The mixed-output coinbase, per output: the post-quantum one is exempt, the legacy one is not.
        self.give_tx(stage, 'the post-quantum output of the mixed-output coinbase', mixed_pq_spend, (ACCEPT,))
        self.give_tx(stage, 'the legacy output of the mixed-output coinbase', mixed_legacy_spend, (REFUSE, MUST_SHIELD))
        t = self.kogany_block(stage, 'a post-quantum coinbase, solved from koganyd\'s getblocktemplate, with the spends',
                              [pq_spend_id, mixed_pq_spend_id])
        self.rec.setdefault('getblocktemplate', []).append({'stage': stage, 'node': 'koganyd', 'pqcoinbase': t.get('pqcoinbase')})
        km.check(t.get('pqcoinbase') == {'step': 1, 'step1height': STEP1, 'step2height': STEP2}, 'koganyd\'s template says step 1: %r' % (t.get('pqcoinbase'),))
        gbt = y.ok('getblocktemplate')
        km.check(gbt.get('pqcoinbase') == t.get('pqcoinbase'), 'ycashd\'s template says the same: %r' % (gbt.get('pqcoinbase'),))
        mined = y.ok('getrawtransaction', pq_spend_id, 1)
        km.check(mined.get('confirmations') == 1, 'the post-quantum coinbase spend is mined on ycashd')
        self.builder_block(stage, 'a legacy (P2PKH) coinbase',
                           lambda gbt: b.ok('getcoinbasetemplatefor', legacy_address, {'previousblockhash': gbt['previousblockhash'], 'txids': []})['data'],
                           (ACCEPT,))
        self.builder_block(stage, 'a Sapling coinbase',
                           lambda gbt: b.ok('getcoinbasetemplatefor', sapling_address, {'previousblockhash': gbt['previousblockhash'], 'txids': []})['data'],
                           (ACCEPT,))
        self.builder_block(stage, 'a P2PK coinbase', lambda gbt: self.repaid(gbt['coinbasetxn']['data'], p2pk)[0], (ACCEPT,))
        # Through a block: the spends the mempool refuses are refused inside a block too.
        self.builder_block(stage, 'a block that carries the legacy coinbase spend', own, (REFUSE, MUST_SHIELD),
                           txs=[legacy_spend])
        self.builder_block(stage, 'a block that carries the legacy and post-quantum coinbase spend', own,
                           (REFUSE, MUST_SHIELD), txs=[both_spend])
        self.builder_block(stage, 'a block that carries the mixed-output coinbase\'s legacy output spend', own,
                           (REFUSE, MUST_SHIELD), txs=[mixed_legacy_spend])
        # A scheme that is not active: no coinbase value from step 1; a zero-value output is not examined.
        self.builder_block(stage, 'an FN-DSA-512 coinbase (not active)',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (REFUSE, SCHEME_INACTIVE))
        self.builder_block(stage, 'a coinbase with a post-quantum and an FN-DSA-512 output',
                           lambda gbt: self.with_outputs(own(gbt), [(50, self.k1_spk), (50, falcon_spk)])[0],
                           (REFUSE, SCHEME_INACTIVE))
        self.builder_block(stage, 'a coinbase with a legacy and an FN-DSA-512 output',
                           lambda gbt: self.with_outputs(own(gbt), [(50, self.to_spk), (50, falcon_spk)])[0],
                           (REFUSE, SCHEME_INACTIVE))
        # The post-quantum shape with a scheme byte that is not a registered scheme's: not a PQ key-hash
        # script, so the scheme rule is silent and the grace period takes it (step 2 refuses it below).
        key_hash = bytes(self.k1_spk)[1:33]
        self.builder_block(stage, 'a TX_PQPKH shape with OP_3 (no registered scheme), with value',
                           lambda gbt: self.repaid(own(gbt), bytes([0x20]) + key_hash + bytes([0x53, 0xc2]))[0], (ACCEPT,))
        self.builder_block(stage, 'a TX_PQPKH shape with OP_0, with value',
                           lambda gbt: self.repaid(own(gbt), bytes([0x20]) + key_hash + bytes([0x00, 0xc2]))[0], (ACCEPT,))
        # The Heartwood decryption rule is asked before the scheme rule on both lines.
        self.two_rules(stage, 'an undecryptable Sapling coinbase with an FN-DSA-512 output (not active)',
                       lambda gbt: self.with_outputs(self.undecryptable(
                           b.ok('getcoinbasetemplatefor', sapling_address,
                                {'previousblockhash': gbt['previousblockhash'], 'txids': []})['data']),
                           [], extra=[(1, falcon_spk)])[0], UNDECRYPTABLE)
        made = {}

        def grace_coinbase(gbt, made=made):
            made['hex'], made['txid'] = self.with_outputs(own(gbt), [(100, self.k1_spk)], extra=[(0, falcon_spk)])
            return made['hex']
        self.builder_block(stage, 'a post-quantum coinbase with a zero-value FN-DSA-512 output', grace_coinbase, (ACCEPT,))
        # That coinbase is exempt from forced shielding and one block old: maturity still binds it.
        young = (made['txid'], 0, v.tx_from_hex(made['hex']).vout[0].nValue)
        young_spend, _ = self.k1_spend([young])
        self.give_tx(stage, 'an immature post-quantum coinbase spent to a transparent output', young_spend,
                     (REFUSE, PREMATURE))
        self.mine_to(STEP2 - 2)
        self.give_tx(stage, 'a mature legacy coinbase spent to a transparent output (the last grace block)', legacy_spend,
                     (REFUSE, MUST_SHIELD))

        # ---- step 2 ----
        stage = 'step 2'
        print('== %s' % stage)
        self.kogany_block('grace period', 'the last block of the grace period, from koganyd\'s template')
        km.check(self.height() == STEP2 - 1, 'the next block is step 2')
        self.coinbase_for(stage, self.k_address, 'pq', 2)
        self.coinbase_for(stage, legacy_address, 'p2pkh', 2)
        self.coinbase_for(stage, p2sh_address, 'p2sh', 2)
        self.coinbase_for(stage, sapling_address, 'sapling', 2)
        self.coinbase_for(stage, falcon_address, 'pq (FN-DSA-512, not active)', 2)
        ref = lambda gbt: {'previousblockhash': gbt['previousblockhash'], 'txids': []}  # noqa: E731
        self.builder_block(stage, 'a legacy (P2PKH) coinbase',
                           lambda gbt: b.ok('getcoinbasetemplatefor', legacy_address, ref(gbt))['data'], (REFUSE, NOT_PQ))
        self.builder_block(stage, 'a P2SH coinbase',
                           lambda gbt: b.ok('getcoinbasetemplatefor', p2sh_address, ref(gbt))['data'], (REFUSE, NOT_PQ))
        self.builder_block(stage, 'a P2PK coinbase', lambda gbt: self.repaid(gbt['coinbasetxn']['data'], p2pk)[0],
                           (REFUSE, NOT_PQ))
        self.builder_block(stage, 'a Sapling coinbase',
                           lambda gbt: b.ok('getcoinbasetemplatefor', sapling_address, ref(gbt))['data'], (REFUSE, SHIELDED_OUT))
        # Shapes that are not the eligible one, a legacy output beside a post-quantum one, and a
        # registered scheme that is not active.
        key_hash = bytes(self.k1_spk)[1:33]
        for label, script in [
                ('a TX_PQPKH with an unregistered scheme (OP_3)', bytes([0x20]) + key_hash + bytes([0x53, 0xc2])),
                ('a TX_PQPKH shape with OP_0', bytes([0x20]) + key_hash + bytes([0x00, 0xc2])),
                ('a TX_PQPKH shape with a 31-byte hash', bytes([0x1f]) + key_hash[:31] + bytes([0x51, 0xc2])),
                ('a TX_PQPKH with a trailing byte', bytes(self.k1_spk) + bytes([0x61])),
                ('a TX_PQPKH pushed with PUSHDATA1', bytes([0x4c, 0x20]) + key_hash + bytes([0x51, 0xc2]))]:
            self.builder_block(stage, label + ' in the coinbase',
                               lambda gbt, script=script: self.repaid(own(gbt), script)[0], (REFUSE, NOT_PQ))
        self.builder_block(stage, 'a coinbase with a post-quantum and a legacy output',
                           lambda gbt: self.with_outputs(own(gbt), [(50, self.k1_spk), (50, self.to_spk)])[0],
                           (REFUSE, NOT_PQ))
        self.builder_block(stage, 'an FN-DSA-512 coinbase (not active)',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (REFUSE, SCHEME_INACTIVE))
        # Two rules broken at once: both lines refuse with the reason the contract's order names first.
        self.two_rules(stage, 'a coinbase with a legacy output, then an FN-DSA-512 output',
                       lambda gbt: self.with_outputs(own(gbt), [(50, self.to_spk), (50, falcon_spk)])[0], SCHEME_INACTIVE)
        self.two_rules(stage, 'a coinbase with an FN-DSA-512 output, then a legacy output',
                       lambda gbt: self.with_outputs(own(gbt), [(50, falcon_spk), (50, self.to_spk)])[0], SCHEME_INACTIVE)
        self.two_rules(stage, 'a Sapling coinbase with a legacy output added (its signature no longer holds)',
                       lambda gbt: self.with_outputs(b.ok('getcoinbasetemplatefor', sapling_address, ref(gbt))['data'],
                                                     [], extra=[(1, self.to_spk)])[0], SHIELDED_OUT)
        self.two_rules(stage, 'a Sapling coinbase with an FN-DSA-512 output added (its signature no longer holds)',
                       lambda gbt: self.with_outputs(b.ok('getcoinbasetemplatefor', sapling_address, ref(gbt))['data'],
                                                     [], extra=[(1, falcon_spk)])[0], SHIELDED_OUT)
        self.two_rules(stage, 'an undecryptable Sapling coinbase with an FN-DSA-512 output',
                       lambda gbt: self.with_outputs(self.undecryptable(
                           b.ok('getcoinbasetemplatefor', sapling_address, ref(gbt))['data']),
                           [], extra=[(1, falcon_spk)])[0], UNDECRYPTABLE)
        self.two_rules(stage, 'a legacy coinbase that pays one zatoshi too much',
                       lambda gbt: self.with_outputs(own(gbt), [(100, self.to_spk)], extra=[(1, self.to_spk)])[0], NOT_PQ)
        km.check(self.height() == STEP2 - 1, 'nothing was accepted')
        for node in (y, k):
            result, error = node.call('getblocktemplate')
            self.rec.setdefault('getblocktemplate', []).append(
                {'stage': stage, 'node': node.name, 'error': error, 'pqcoinbase': (result or {}).get('pqcoinbase')})
        # The next block is the step 2 block: the legacy coinbase mined long before is no longer under
        # forced shielding, before that block exists. A reorg across the height takes the spend out of
        # both mempools and puts it back.
        spent = v.tx_from_hex(legacy_spend)
        spent.rehash()
        legacy_spend_id = '%064x' % spent.sha256
        self.give_tx(stage, 'the old legacy coinbase spent to a transparent output (the next block is step 2)',
                     legacy_spend, (ACCEPT,))
        self.reorg_across(stage, 'a reorg across step 2', legacy_spend, legacy_spend_id)
        # The builder has no step 2: the block that spends a legacy coinbase to a transparent output is
        # invalid under its rules, so it is left behind from here and ycashd's template is the source.
        t = self.kogany_block(stage, 'a post-quantum coinbase, solved from koganyd\'s getblocktemplate, with the legacy spend',
                              [legacy_spend_id], builder=False)
        km.check(t.get('pqcoinbase') == {'step': 2, 'step1height': STEP1, 'step2height': STEP2}, 'koganyd\'s template says step 2: %r' % (t.get('pqcoinbase'),))
        km.check(self.height() == STEP2, 'the step 2 block is in')
        mined = y.ok('getrawtransaction', legacy_spend_id, 1)
        km.check(mined.get('confirmations') == 1, 'the legacy coinbase spend is mined on ycashd')
        self.builder_block(stage, 'a legacy (P2PKH) coinbase above the step 2 height',
                           lambda gbt: self.repaid(own(gbt), self.to_spk)[0], (REFUSE, NOT_PQ), source=y)
        self.builder_block(stage, 'an FN-DSA-512 coinbase (not active) above the step 2 height',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (REFUSE, SCHEME_INACTIVE), source=y)
        # The legacy output of the mixed-output coinbase, released like every coinbase output.
        spent = v.tx_from_hex(mixed_legacy_spend)
        spent.rehash()
        self.give_tx(stage, 'the legacy output of the mixed-output coinbase', mixed_legacy_spend, (ACCEPT,))
        self.kogany_block(stage, 'a post-quantum coinbase from koganyd\'s template, with that spend',
                          ['%064x' % spent.sha256], builder=False)
        km.check(self.height() == FALCON - 1, 'the next block is at the Falcon height')
        # From the Falcon height FN-DSA-512 is active: the coinbase and the call that builds it.
        self.coinbase_for(stage, falcon_address, 'pq (FN-DSA-512, active)', 2)
        self.builder_block(stage, 'an FN-DSA-512 coinbase at the Falcon height',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (ACCEPT,), source=y)
        # A step 2 block from ycashd's own template and miner (its wallet's post-quantum address).
        before = k.ok('getbestblockhash')
        raw = y.ok('getblock', y.ok('generate', 1)[0], 0)
        answer = self.give_block(raw, [k])['koganyd']
        self.row(stage, 'block %d: built and mined by ycashd under step 2' % self.height(), (ACCEPT,),
                 (ACCEPT, None, 'mined'), answer)
        km.check(k.ok('getbestblockhash') != before, 'koganyd took ycashd\'s step 2 block')
        self.builder_block(stage, 'a post-quantum coinbase with zero-value legacy and data outputs',
                           lambda gbt: self.with_outputs(own(gbt), [(100, self.k1_spk)],
                                                         extra=[(0, self.to_spk), (0, op_return)])[0],
                           (ACCEPT,), source=y)
        self.coinbase_for(stage, self.k_address, 'pq', 2)

        tips = self.tips()
        self.rec['tips'] = tips
        self.rec['height'] = self.height()
        if tips['ycashd'] != tips['koganyd']:
            self.rec['disagreements'].append({'what': 'the tips', 'tips': tips})
        print('tips at %d: %s' % (self.rec['height'], json.dumps(tips, sort_keys=True)))
        if not self.args.no_restart_guard:
            self.restart_with_other_heights(tips)

    def run_falcon_in_grace(self):
        """The second schedule: the Falcon height inside the grace period (step 1 < Falcon < step 2), on a
        chain of its own. FN-DSA-512 is refused below the Falcon height and accepted from it in the grace
        period, and under step 2 with Falcon active a legacy output beside an FN-DSA-512 one is refused
        under the step 2 output rule (`bad-cb-pq-only-output-not-pq`), a Sapling one under the shielded
        rule."""
        v, pq = self.fw.v, self.fw.pq
        os.makedirs(self.workdir, exist_ok=True)
        self.solver = km.load_solver(self.args.ycash6_qa)
        self.k1 = v.pq_owner_secret('pq-coinbase-mixed-k1')
        self.k1_spk = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(self.k1)[32:64])
        self.k_address, self.k2_spk = regtest_pq_address()
        falcon_address, falcon_spk = regtest_pq_address(2)
        print('== the second schedule (Falcon at %d, in the grace period); workdir %s' % (self.falcon, self.workdir))
        self.start()
        y, b = self.y, self.b
        self.to_spk = bytes.fromhex(y.ok('validateaddress', y.ok('getnewaddress'))['scriptPubKey'])
        sapling_address = y.ok('z_getnewaddress', 'sapling')
        own = lambda gbt: gbt['coinbasetxn']['data']  # noqa: E731
        ref = lambda gbt: {'previousblockhash': gbt['previousblockhash'], 'txids': []}  # noqa: E731
        stage = 'Falcon in the grace period'
        self.mine_to(STEP1 - 1)
        self.builder_block(stage, 'an FN-DSA-512 coinbase in the grace period, below the Falcon height',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (REFUSE, SCHEME_INACTIVE))
        self.mine_to(self.falcon - 1)
        self.coinbase_for(stage, falcon_address, 'pq (FN-DSA-512, active)', 1)
        self.builder_block(stage, 'an FN-DSA-512 coinbase at the Falcon height, in the grace period',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (ACCEPT,))
        self.builder_block(stage, 'a coinbase with a legacy and an FN-DSA-512 output, Falcon active',
                           lambda gbt: self.with_outputs(own(gbt), [(50, self.to_spk), (50, falcon_spk)])[0], (ACCEPT,))
        self.mine_to(STEP2 - 1)
        stage = 'step 2, Falcon active'
        self.builder_block(stage, 'an FN-DSA-512 coinbase at the step 2 height',
                           lambda gbt: self.repaid(own(gbt), falcon_spk)[0], (ACCEPT,))
        self.two_rules(stage, 'a coinbase with a legacy output, then an FN-DSA-512 output',
                       lambda gbt: self.with_outputs(own(gbt), [(50, self.to_spk), (50, falcon_spk)])[0], NOT_PQ)
        self.two_rules(stage, 'a coinbase with an FN-DSA-512 output, then a legacy output',
                       lambda gbt: self.with_outputs(own(gbt), [(50, falcon_spk), (50, self.to_spk)])[0], NOT_PQ)
        self.two_rules(stage, 'a Sapling coinbase with an FN-DSA-512 output added (its signature no longer holds)',
                       lambda gbt: self.with_outputs(b.ok('getcoinbasetemplatefor', sapling_address, ref(gbt))['data'],
                                                     [], extra=[(1, falcon_spk)])[0], SHIELDED_OUT)
        tips = self.tips()
        self.rec['tips'], self.rec['height'] = tips, self.height()
        if tips['ycashd'] != tips['koganyd']:
            self.rec['disagreements'].append({'what': 'the tips', 'tips': tips})
        print('tips at %d: %s' % (self.rec['height'], json.dumps(tips, sort_keys=True)))

    def restart_with_other_heights(self, tips):
        """The changed-heights guard (not a consensus rule): each node, restarted with a step 2 height
        that differs at or below its tip, refuses to start and says so; with the old height it starts on
        its tip. ycashd names -reindex, koganyd its state cache directory."""
        stage = 'restart'
        print('== %s' % stage)
        a, pb, wd = self.args, self.port_base, self.workdir
        other = STEP2 - 1

        def stopped(node, proc):
            try:
                node.call('stop')
            except Exception:  # noqa: BLE001 (the node closes the connection as it stops)
                pass
            proc.wait(120)

        def refusal(proc, logs):
            """(verdict, reason, text) of a start that must fail: the process ends and a log names the guard."""
            try:
                proc.wait(120)
            except subprocess.TimeoutExpired:
                r1.stop(proc)
                return (ACCEPT, None, 'the node started')
            for path in logs:
                if os.path.exists(path):
                    with open(path, errors='replace') as f:
                        for line in f.read().splitlines():
                            if HEIGHTS_CHANGED in line:
                                return (REFUSE, HEIGHTS_CHANGED, line[line.index(HEIGHTS_CHANGED):])
            return (REFUSE, 'exit %s' % proc.returncode, 'the node ended without naming the guard')

        stopped(self.y, self.procs[0])
        proc, _ = start_ycashd(a.ycashd, wd, 'ycashd', pb + 1, pb + 2, other)
        cxx = refusal(proc, [os.path.join(wd, 'ycashd.out'), os.path.join(wd, 'ycashd', 'regtest', 'debug.log')])
        stopped(self.k, self.procs[2])
        proc = km.start_zakurad(a.koganyd, wd, kogany_toml(wd, pb + 5, pb + 6, pb + 7, self.k_address, other,
                                                         params=a.sapling_output_params), False)
        kog = refusal(proc, [os.path.join(wd, 'zakurad.out')])
        self.row(stage, 'a start with step 2 at %d on a chain validated with %d' % (other, STEP2),
                 (REFUSE, HEIGHTS_CHANGED), cxx, kog, compare='reason')
        # The old heights: both start, on the tips they had.
        self.procs[0], _ = start_ycashd(a.ycashd, wd, 'ycashd', pb + 1, pb + 2, STEP2)
        r1.wait(lambda: self.y.ok('getbestblockhash') == tips['ycashd'], 'ycashd back on its tip')
        self.procs[2] = km.start_zakurad(a.koganyd, wd, self.rec['koganyd_toml'], False)
        km.wait_up(self.k, self.procs[2], 'koganyd')
        r1.wait(lambda: self.k.ok('getbestblockhash') == tips['koganyd'], 'koganyd back on its tip')
        back = [(ACCEPT, None, n.ok('getbestblockhash')) for n in (self.y, self.k)]
        self.row(stage, 'a start with the old heights', (ACCEPT,), back[0], back[1])


class Framework:
    """What the script takes from ycash6's test framework (read-only): the transaction and block
    types and the block solver, and the SLH-DSA signer."""

    def __init__(self, qa_dir):
        sys.path.insert(0, qa_dir)
        from test_framework import pq, vault
        from test_framework.mininode import CBlock, CTransaction
        from test_framework.mininode import CTxOut
        self.pq, self.v, self.CBlock, self.CTransaction, self.CTxOut = pq, vault, CBlock, CTransaction, CTxOut


def regtest_pq_address(scheme=1):
    """A regtest plain-YEC address of `scheme` (1 SLH-DSA-SHA2-128s, 2 FN-DSA-512) and its TX_PQPKH
    script, from the shared address vectors (`testdata/yellowback/pq_address_vectors.json`). Nobody
    holds its key."""
    path = os.path.join(HERE, '..', '..', '..', 'testdata', 'yellowback', 'pq_address_vectors.json')
    with open(path, encoding='utf8') as f:
        for vector in json.load(f)['valid']:
            if (vector['network'], vector['coin'], vector['scheme']) == ('regtest', 'yec', scheme) and int(vector['keyhash'], 16):
                return (vector['address'],
                        bytes([0x20]) + bytes.fromhex(vector['keyhash']) + bytes([0x50 + scheme, 0xc2]))
    raise km.Failure('no regtest address of scheme %d in the shared vectors' % scheme)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--koganyd', required=True)
    ap.add_argument('--ycashd', required=True)
    ap.add_argument('--ycash6-qa', required=True, help="ycash6's qa/rpc-tests (test_framework), read-only")
    ap.add_argument('--workdir')
    ap.add_argument('--port-base', type=int, default=36200)
    ap.add_argument('--record')
    ap.add_argument('--sign-processes', type=int, default=2)
    ap.add_argument('--sapling-output-params',
                    help="koganyd's mining.sapling_output_params (default: koganyd's own search)")
    ap.add_argument('--no-restart-guard', action='store_true',
                    help='leave the restart leg out (a ycashd without the changed-heights guard)')
    ap.add_argument('--no-second-schedule', action='store_true',
                    help='leave out the second chain, with the Falcon height inside the grace period')
    args = ap.parse_args(argv)
    fw = Framework(os.path.abspath(args.ycash6_qa))
    run = Mixed(args, fw)
    failure = None
    legs = [(run, run.run)]
    try:
        run.run()
        run.stop()
        run.procs = []
        if not args.no_second_schedule:
            second = Mixed(args, fw, falcon=FALCON_IN_GRACE, port_base=args.port_base + 20,
                           workdir=os.path.join(run.workdir, 'falcon-in-grace'))
            legs.append((second, second.run_falcon_in_grace))
            run.rec['second_schedule'] = second.rec['schedule']
            second.run_falcon_in_grace()
    except (km.Failure, km.RpcError, r1.RpcError, AssertionError) as e:
        failure = '%s: %s' % (type(e).__name__, e)
        run.rec['failure'] = failure
    finally:
        try:
            for leg, _ in legs:
                if leg.procs:
                    leg.stop()
        finally:
            for leg, _ in legs[1:]:
                run.rec['rows'] += leg.rec['rows']
                run.rec['disagreements'] += leg.rec['disagreements']
                run.rec['text_differences'] += leg.rec['text_differences']
                run.rec.setdefault('two_rules', []).extend(leg.rec.get('two_rules', []))
            if args.record:
                with open(args.record, 'w', encoding='utf8') as fh:
                    json.dump(run.rec, fh, indent=1, sort_keys=True, default=str)
    rows = run.rec['rows']
    print('%d questions, %d disagreements, %d refusals with different wording'
          % (len(rows), len(run.rec['disagreements']), len(run.rec['text_differences'])))
    for d in run.rec['disagreements']:
        print('DISAGREEMENT %s' % json.dumps(d, sort_keys=True, default=str))
    if failure:
        print('FAILED %s' % failure)
    return 1 if failure or run.rec['disagreements'] else 0


if __name__ == '__main__':
    sys.exit(main())
