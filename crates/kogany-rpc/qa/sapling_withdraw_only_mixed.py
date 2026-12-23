#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Sapling withdraw-only on one regtest chain given to a ycashd and a koganyd.

    python crates/kogany-rpc/qa/sapling_withdraw_only_mixed.py \\
        --koganyd <koganyd, the --features yugen build> --ycashd <ycashd> \\
        --ycash6-qa <ycash6 tree>/qa/rpc-tests --yugen-leafverify <yugen-leafverify> \\
        [--workdir DIR] [--port-base N] [--record FILE]

The rule (ycash6 doc/yugen-node.md "Sapling withdraw-only", cross-line contract rules 1 to 6):
from its own height W a transaction whose Sapling value balance is negative is invalid
(`bad-txns-sapling-withdraw-only`). Regtest: Vault (and so PQREADY and step 1) at 16, Yugen at
32, step 2 of the PQ coinbase rule at 200, W at 230. Three nodes, none of them peered; every
block and every transaction is given to each judge through its own RPC and the answers are
compared:

    ycashd   the C++ line, with W
    koganyd  the Rust line, with W, a post-quantum `mining.miner_address`
    builder  a second ycashd with no step 2 and no W: its wallet makes every transaction
             (deposits into Sapling included, whatever the height) and its template the blocks

What is asked of both lines, in order:

    below W      a transparent-to-Sapling deposit (between Yugen and W) is accepted, in the
                 mempool and in a block; `getblockchaininfo.saplingWithdrawOnly` is equal
    the boundary with the next block W-1, a deposit, a transaction spending its transparent
                 change (a descendant) and a Sapling withdrawal with Sapling change are in both
                 mempools; block W-1 is mined without them: when it connects the deposit and its
                 descendant leave both mempools and the withdrawal stays; a block W with the
                 deposit is refused; a block from koganyd's own template carries the withdrawal
    from W       a new deposit is refused in the mempool and in a block; a Sapling-to-Sapling
                 payment and a Sapling withdrawal with Sapling change are accepted and mined
    a reorg      both judges go back to the block before W-1 (next block W-1): the new deposit
                 is accepted; the tip returns (next block above W): it leaves both mempools
    a deeper reorg
                 all three nodes go back to W-3 and a side branch is mined whose tip is exactly
                 W-1, its blocks W-2 and W-1 each holding a deposit: a deposit in both mempools
                 before it leaves them when W-1 connects (next block W), is refused when sent
                 again, and a block W on the side branch with it is refused; then the longer
                 chain returns, disconnecting the side block W-1 that holds a deposit: neither
                 side deposit is in a mempool (next block above W), and it is refused when sent
    restart      each judge, restarted with another W, refuses to start (the changed-height
                 guard), and starts again on its tip with the old one

The exit status is 1 when the two lines gave a different verdict or reason anywhere, or ended on
different tips.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from io import BytesIO

sys.dont_write_bytecode = True  # ycash6's test framework is imported from another tree: leave it untouched
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', 'testdata', 'mixed-shapes'))
import kogany_mines as km  # noqa: E402
import record as r1  # noqa: E402
from pq_coinbase_mixed import (  # noqa: E402
    ACCEPT, AWARE, REFUSE, Framework, Mixed, VAULT_BRANCH, reason_of, regtest_pq_address,
)

YUGEN_BRANCH = '59474e30'
VAULT, YUGEN, STEP2, W = 16, 32, 200, 230
RULE = 'bad-txns-sapling-withdraw-only'
HEIGHT_CHANGED = 'The Sapling withdraw-only height has changed'
COIN = 100000000


def kogany_toml(workdir, p2p, rpc, v2, miner, w=W):
    root = os.path.join(workdir, 'kogany')
    heights = '\n'.join(['%s = 1' % k for k in km.ACTIVATION_KEYS]
                        + ['Vault = %d' % VAULT, 'Yugen = %d' % YUGEN,
                           'pq_coinbase_step2_height = %d' % STEP2,
                           'sapling_withdraw_only_height = %d' % w])
    return '''[network]
listen_addr = "127.0.0.1:{p2p}"
initial_testnet_peers = []
p2p_stack = "legacy"
cache_dir = "{root}/network"
identity_dir = "{root}/identity"

[network.network]
regtest = true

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

[tracing]
use_color = false
filter = "info"
'''.format(p2p=p2p, rpc=rpc, v2=v2, root=root, heights=heights, miner=miner)


def start_ycashd(binary, helper, workdir, name, port, rpcport, judge, w=W):
    """A judge has step 2 and W; the builder has neither."""
    datadir = os.path.join(workdir, name)
    os.makedirs(datadir, exist_ok=True)
    with open(os.path.join(datadir, 'ycash.conf'), 'w') as f:
        f.write('regtest=1\nshowmetrics=0\nrpcuser=u\nrpcpassword=p\nport=%d\nrpcport=%d\n'
                'listenonion=0\n' % (port, rpcport))
    args = [binary, '-datadir=' + datadir, '-discover=0', '-listen=0', '-connect=0', '-txindex',
            '-experimentalfeatures', AWARE, '-yugenverifier=' + helper]
    args += ['-nuparams=%s:1' % b for b in r1.NUPARAMS]
    args += ['-nuparams=%s:%d' % (VAULT_BRANCH, VAULT), '-nuparams=%s:%d' % (YUGEN_BRANCH, YUGEN)]
    if judge:
        args += ['-pqcoinbaseonlyheight=%d' % STEP2, '-saplingwithdrawonlyheight=%d' % w]
    log = open(os.path.join(workdir, name + '.out'), 'a')
    return subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT), args


class WithdrawOnly(Mixed):
    def __init__(self, args, fw):
        super().__init__(args, fw)
        self.rec['schedule'] = {'vault': VAULT, 'yugen': YUGEN, 'step2': STEP2, 'withdraw_only': W}

    # ---------------------------------------------------------------- the nodes

    def start(self):
        a, pb, wd = self.args, self.port_base, self.workdir
        proc, argv = start_ycashd(a.ycashd, a.yugen_leafverify, wd, 'ycashd', pb + 1, pb + 2, True)
        self.procs.append(proc)
        self.rec['ycashd_args'] = argv[1:]
        self.y = r1.Node('ycashd', pb + 2)
        proc, _ = start_ycashd(a.ycashd, a.yugen_leafverify, wd, 'builder', pb + 3, pb + 4, False)
        self.procs.append(proc)
        self.b = r1.Node('builder', pb + 4)
        for node in (self.y, self.b):
            r1.wait(lambda: node.ok('getblockcount') == 0, node.name)
        toml = kogany_toml(wd, pb + 5, pb + 6, pb + 7, self.k_address)
        self.rec['koganyd_toml'] = toml
        self.k = km.Node('koganyd', pb + 6)
        proc = km.start_zakurad(a.koganyd, wd, toml, False)
        self.procs.append(proc)
        km.wait_up(self.k, proc, 'koganyd')

    def generate(self, n):
        """`n` blocks from the builder's own miner (a legacy coinbase, before step 2), given to both judges."""
        km.check(self.b.ok('getblockcount') + n < STEP2, 'the builder mines legacy coinbases below step 2 only')
        for bh in self.b.ok('generate', n):
            raw = self.b.ok('getblock', bh, 0)
            for node in (self.y, self.k):
                answer = node.ok('submitblock', raw)
                km.check(answer is None, '%s refused the builder\'s block %s: %r' % (node.name, bh, answer))
        self.settle()

    def settle(self):
        want = self.b.ok('getbestblockhash')
        for node in (self.y, self.k):
            r1.wait(lambda: node.ok('getbestblockhash') == want, node.name + ' at the builder\'s tip', 60)

    def height(self):
        return self.b.ok('getblockcount')

    def block(self, stage, label, txs, expected):
        """A block on the tip from the builder's template with the transactions `txs` (hex), its coinbase
        paid to koganyd's post-quantum address from step 2. Given to both judges, and to the builder when
        both accept it."""
        gbt = self.b.ok('getblocktemplate')
        coinbase = self.claiming(gbt, txs)
        if gbt['height'] >= STEP2:
            coinbase, _ = self.repaid(coinbase, self.k_spk)
        block = self.block_from(gbt, coinbase, list(txs))
        answers = self.give_block(block, [self.y, self.k])
        self.row(stage, 'block %d: %s' % (gbt['height'], label), expected, answers['ycashd'], answers['koganyd'],
                 compare='reason')
        if answers['ycashd'][0] == ACCEPT and answers['koganyd'][0] == ACCEPT:
            self.give_block(block, [self.b])
            self.settle()
            self.wallet_saw([self.b.ok('decoderawtransaction', h)['txid'] for h in txs])
        return answers

    def wallet_saw(self, txids):
        """The builder's wallet takes blocks in asynchronously: wait until it has the mined `txids` as
        confirmed, so it does not spend their inputs again."""
        def seen():
            return all(self.b.ok('gettransaction', t)['confirmations'] >= 1 for t in txids)
        r1.wait(seen, 'the builder\'s wallet sees its mined transactions', 60)

    def claiming(self, gbt, txs):
        """The template's coinbase claiming the fees of `txs` only (those of the template's transactions
        among them; another transaction's fee is left unclaimed), so a block that leaves some of the
        builder's mempool out is not refused for its coinbase amount."""
        fees = {t['data']: t['fee'] for t in gbt['transactions']}
        drop = sum(fees.values()) - sum(fees.get(h, 0) for h in txs)
        tx = self.fw.CTransaction()
        tx.deserialize(BytesIO(bytes.fromhex(gbt['coinbasetxn']['data'])))
        largest = max(tx.vout, key=lambda o: o.nValue)
        largest.nValue -= drop
        tx.rehash()
        return tx.serialize().hex()

    def empty_blocks_to(self, height):
        while self.height() < height:
            if self.height() + 1 < STEP2:
                self.generate(min(height - self.height(), STEP2 - 1 - self.height(), 20))
            else:
                self.block('mining', 'an empty block', [], (ACCEPT,))

    # ---------------------------------------------------------------- the wallet (the builder's)

    def wallet_tx(self, fromaddr, amounts):
        """z_sendmany on the builder; (hex, txid) of the transaction, which stays in the builder's mempool.
        The wallet takes blocks in asynchronously: wait until `fromaddr` has the confirmed funds."""
        need = sum(v for _, v in amounts) + Decimal('0.01')
        r1.wait(lambda: Decimal(str(self.b.ok('z_getbalance', fromaddr, 1))) >= need,
                'the builder\'s wallet holds %s at %s' % (need, fromaddr), 60)
        opid = self.b.ok('z_sendmany', fromaddr, [{'address': a, 'amount': v} for a, v in amounts], 1, None,
                         'AllowFullyTransparent')
        deadline = time.time() + 300
        while time.time() < deadline:
            res = self.b.ok('z_getoperationresult', [opid])
            if res:
                km.check(res[0]['status'] == 'success', 'z_sendmany on the builder: %r' % (res[0],))
                txid = res[0]['result']['txid']
                return self.b.ok('getrawtransaction', txid), txid
            time.sleep(0.5)
        raise km.Failure('z_sendmany did not finish')

    def vb(self, txid):
        return self.b.ok('getrawtransaction', txid, 1).get('valueBalanceZat')

    def child_of(self, parent_txid, address):
        """A transaction spending `parent_txid`'s transparent output (to `address`, or the first one when None;
        the wallet's change), to the builder's address."""
        parent = self.b.ok('getrawtransaction', parent_txid, 1)
        for out in parent['vout']:
            if out['scriptPubKey'].get('addresses') and (address is None or address in out['scriptPubKey']['addresses']):
                zat = out['valueZat']
                raw = self.b.ok('createrawtransaction', [{'txid': parent_txid, 'vout': out['n']}],
                                {self.t2: Decimal(zat - 100000) / COIN})
                signed = self.b.ok('signrawtransaction', raw, [{'txid': parent_txid, 'vout': out['n'],
                                                                'scriptPubKey': out['scriptPubKey']['hex'],
                                                                'amount': Decimal(zat) / COIN}])
                km.check(signed['complete'], 'the builder signs the child: %r' % (signed,))
                return signed['hex'], self.b.ok('decoderawtransaction', signed['hex'])['txid']
        raise km.Failure('no output of %s pays %s' % (parent_txid, address))

    def info(self, stage, label):
        """`getblockchaininfo.saplingWithdrawOnly` on both judges: equal, and as expected."""
        want = {'height': W, 'nextblock': self.height() + 1 >= W}
        got = [n.ok('getblockchaininfo').get('saplingWithdrawOnly') for n in (self.y, self.k)]
        cxx, kog = [(ACCEPT, json.dumps(g, sort_keys=True), json.dumps(g, sort_keys=True)) for g in got]
        ok = self.row(stage, 'getblockchaininfo.saplingWithdrawOnly (%s)' % label, (ACCEPT,), cxx, kog,
                      compare='reason')
        if ok and got[0] != want:
            self.rec['disagreements'].append({'stage': stage, 'what': label, 'expected': want, 'got': got[0]})
            print('  DISAGREEMENT saplingWithdrawOnly %r, expected %r' % (got[0], want))

    def in_mempools(self, stage, label, txid, expected_in):
        got = [(ACCEPT if (txid in n.ok('getrawmempool')) == expected_in else REFUSE, None,
                'in the mempool' if txid in n.ok('getrawmempool') else 'not in the mempool')
               for n in (self.y, self.k)]
        self.row(stage, label, (ACCEPT,), got[0], got[1])

    # ---------------------------------------------------------------- the run

    def run(self):
        self.workdir = self.workdir or self.args.workdir or tempfile.mkdtemp(prefix='sapling-wo-mixed-')
        os.makedirs(self.workdir, exist_ok=True)
        self.solver = km.load_solver(self.args.ycash6_qa)
        self.k_address, self.k_spk = regtest_pq_address()
        print('workdir %s' % self.workdir)
        self.start()
        y, k, b = self.y, self.k, self.b

        # ---- coins: the builder's wallet, all made below step 2 ----
        self.empty_blocks_to(110)
        t1 = self.t1 = b.ok('getnewaddress')
        self.t2 = b.ok('getnewaddress')
        z1 = b.ok('z_getnewaddress', 'sapling')
        z2 = self.z2 = b.ok('z_getnewaddress', 'sapling')
        for _ in range(6):   # two more coins than the first legs use: the deeper reorg's deposits
            b.ok('sendtoaddress', t1, 10)
        self.generate(1)

        stage = 'below W'
        print('== %s' % stage)
        hexd, txid = self.wallet_tx(t1, [(z1, Decimal('5'))])
        km.check(self.vb(txid) < 0, 'a deposit has a negative value balance')
        self.give_tx(stage, 'a transparent-to-Sapling deposit at height %d' % (self.height() + 1), hexd, (ACCEPT,))
        self.block(stage, 'the deposit', [hexd], (ACCEPT,))
        self.generate(1)
        self.info(stage, 'next block %d' % (self.height() + 1))

        # ---- up to W - 2 (the next block W - 1) ----
        self.empty_blocks_to(W - 2)
        stage = 'the boundary'
        print('== %s' % stage)
        self.info(stage, 'next block W-1')
        d1, d1_txid = self.wallet_tx(t1, [(z1, Decimal('1'))])
        c1, c1_txid = self.child_of(d1_txid, None)
        s1, s1_txid = self.wallet_tx(z1, [(self.t2, Decimal('1'))])
        km.check(self.vb(s1_txid) > 0, 'a withdrawal has a positive value balance')
        for label, h in (('a deposit', d1), ('its descendant', c1), ('a withdrawal with Sapling change', s1)):
            self.give_tx(stage, '%s, next block W-1' % label, h, (ACCEPT,))
        self.block(stage, 'W-1 without them', [], (ACCEPT,))
        self.info(stage, 'next block W')
        self.in_mempools(stage, 'the deposit left the mempool at the boundary', d1_txid, False)
        self.in_mempools(stage, 'its descendant left with it', c1_txid, False)
        self.in_mempools(stage, 'the withdrawal stayed', s1_txid, True)
        self.block(stage, 'W with the deposit', [d1], (REFUSE, RULE))
        self.kogany_block(stage, 'W from koganyd\'s template, with the withdrawal', want_txids=[s1_txid])
        self.wallet_saw([s1_txid])

        stage = 'from W'
        print('== %s' % stage)
        d2, d2_txid = self.wallet_tx(t1, [(z2, Decimal('1'))])
        self.give_tx(stage, 'a new deposit', d2, (REFUSE, RULE))
        self.give_tx(stage, 'the boundary\'s deposit, sent again', d1, (REFUSE, RULE))
        self.block(stage, 'with the new deposit', [d2], (REFUSE, RULE))
        s2, s2_txid = self.wallet_tx(z1, [(z2, Decimal('0.5'))])
        km.check(self.vb(s2_txid) > 0, 'a Sapling-to-Sapling payment pays its fee from Sapling')
        self.give_tx(stage, 'a Sapling-to-Sapling payment', s2, (ACCEPT,))
        self.block(stage, 'with the Sapling-to-Sapling payment', [s2], (ACCEPT,))
        s3, _ = self.wallet_tx(z2, [(self.t2, Decimal('0.2'))])
        self.give_tx(stage, 'a Sapling withdrawal with Sapling change', s3, (ACCEPT,))
        self.block(stage, 'with the withdrawal', [s3], (ACCEPT,))
        self.info(stage, 'next block %d' % (self.height() + 1))

        stage = 'a reorg'
        print('== %s' % stage)
        tip = b.ok('getbestblockhash')
        back_to = b.ok('getblockhash', W - 1)            # invalidated: the tip becomes W - 2
        for node in (y, k):
            node.ok('invalidateblock', back_to)
        for node in (y, k):
            r1.wait(lambda: node.ok('getblockcount') == W - 2, node.name + ' back at W-2', 60)
        self.give_tx(stage, 'the new deposit, next block W-1', d2, (ACCEPT,))
        for node in (y, k):
            node.ok('reconsiderblock', back_to)
        for node in (y, k):
            r1.wait(lambda: node.ok('getbestblockhash') == tip, node.name + ' back on the tip', 60)
        deadline = time.time() + 60
        while time.time() < deadline and any(d2_txid in n.ok('getrawmempool') for n in (y, k)):
            time.sleep(0.5)
        self.in_mempools(stage, 'the tip returned above W: the deposit left the mempool', d2_txid, False)
        self.give_tx(stage, 'the new deposit, sent again above W', d2, (REFUSE, RULE))

        self.deeper_reorg(d2, d2_txid)

        tips = self.tips()
        self.row('end', 'both lines on one tip', (ACCEPT,), (ACCEPT, None, tips['ycashd']),
                 (ACCEPT if tips['koganyd'] == tips['ycashd'] else REFUSE, None, tips['koganyd']))
        if not self.args.no_restart_guard:
            self.restart_with_other_height(tips)

    def left_mempools(self, txid):
        """Wait (a mempool may update after the tip moves) until `txid` is in neither judge's mempool."""
        deadline = time.time() + 60
        while time.time() < deadline and any(txid in n.ok('getrawmempool') for n in (self.y, self.k)):
            time.sleep(0.5)

    def deeper_reorg(self, d2, d2_txid):
        """A side branch whose tip is exactly W-1, then a reorg that disconnects its block W-1 holding
        a deposit (contract rule 6: a reorg to a next height >= W removes every deposit)."""
        stage = 'a deeper reorg'
        print('== %s' % stage)
        y, k, b = self.y, self.k, self.b
        tip = b.ok('getbestblockhash')
        fork = b.ok('getblockhash', W - 2)               # invalidated: every node's tip becomes W - 3
        for node in (y, k, b):
            node.ok('invalidateblock', fork)
        for node in (y, k, b):
            r1.wait(lambda: node.ok('getblockcount') == W - 3, node.name + ' back at W-3', 60)
        self.info(stage, 'next block W-2 on the side branch')
        # The side block W-2 holds a deposit, so it is not the invalidated block again.
        self.block(stage, 'W-2 on the side branch, holding the deposit %s' % d2_txid[:16], [d2], (ACCEPT,))
        d4, d4_txid = self.wallet_tx(self.t1, [(self.z2, Decimal('1'))])
        d5, d5_txid = self.wallet_tx(self.t1, [(self.z2, Decimal('1'))])
        km.check(self.vb(d4_txid) < 0 and self.vb(d5_txid) < 0, 'a deposit has a negative value balance')
        self.give_tx(stage, 'a deposit, next block W-1 on the side branch', d5, (ACCEPT,))
        self.block(stage, 'W-1 on the side branch, holding the deposit %s' % d4_txid[:16], [d4], (ACCEPT,))
        km.check(self.height() == W - 1, 'the side branch\'s tip is W-1')
        self.info(stage, 'the side branch\'s tip is W-1, next block W')
        self.left_mempools(d5_txid)
        self.in_mempools(stage, 'the side branch reached W-1: the other deposit left the mempool', d5_txid, False)
        self.give_tx(stage, 'that deposit, sent again on the side branch (next block W)', d5, (REFUSE, RULE))
        self.block(stage, 'W on the side branch with a deposit', [d5], (REFUSE, RULE))
        for node in (y, k, b):
            node.ok('reconsiderblock', fork)
        for node in (y, k, b):
            r1.wait(lambda: node.ok('getbestblockhash') == tip, node.name + ' back on the longer chain', 60)
        for txid in (d2_txid, d4_txid):
            self.left_mempools(txid)
        self.in_mempools(stage, 'the side block W-1 was disconnected (next block above W): its deposit is not '
                         'in the mempool', d4_txid, False)
        self.in_mempools(stage, 'nor is the side block W-2\'s deposit', d2_txid, False)
        self.give_tx(stage, 'the disconnected block W-1\'s deposit, sent again above W', d4, (REFUSE, RULE))
        self.in_mempools(stage, 'the other deposit is not in the mempool either', d5_txid, False)
        self.info(stage, 'next block %d' % (self.height() + 1))

    def restart_with_other_height(self, tips):
        stage = 'restart'
        print('== %s' % stage)
        a, pb, wd = self.args, self.port_base, self.workdir
        other = W + 5

        def stopped(node, proc):
            try:
                node.call('stop')
            except Exception:  # noqa: BLE001 (the node closes the connection as it stops)
                pass
            proc.wait(120)

        def refusal(proc, logs):
            try:
                proc.wait(120)
            except subprocess.TimeoutExpired:
                r1.stop(proc)
                return (ACCEPT, None, 'the node started')
            for path in logs:
                if os.path.exists(path):
                    with open(path, errors='replace') as f:
                        for line in f.read().splitlines():
                            if HEIGHT_CHANGED in line:
                                return (REFUSE, HEIGHT_CHANGED, line[line.index(HEIGHT_CHANGED):])
            return (REFUSE, 'exit %s' % proc.returncode, 'the node ended without naming the guard')

        stopped(self.y, self.procs[0])
        proc, _ = start_ycashd(a.ycashd, a.yugen_leafverify, wd, 'ycashd', pb + 1, pb + 2, True, other)
        cxx = refusal(proc, [os.path.join(wd, 'ycashd.out'), os.path.join(wd, 'ycashd', 'regtest', 'debug.log')])
        stopped(self.k, self.procs[2])
        proc = km.start_zakurad(a.koganyd, wd, kogany_toml(wd, pb + 5, pb + 6, pb + 7, self.k_address, other), False)
        kog = refusal(proc, [os.path.join(wd, 'zakurad.out')])
        self.row(stage, 'a start with W at %d on a chain validated with %d' % (other, W),
                 (REFUSE, HEIGHT_CHANGED), cxx, kog, compare='reason')
        self.procs[0], _ = start_ycashd(a.ycashd, a.yugen_leafverify, wd, 'ycashd', pb + 1, pb + 2, True)
        r1.wait(lambda: self.y.ok('getbestblockhash') == tips['ycashd'], 'ycashd back on its tip')
        self.procs[2] = km.start_zakurad(a.koganyd, wd, self.rec['koganyd_toml'], False)
        km.wait_up(self.k, self.procs[2], 'koganyd')
        r1.wait(lambda: self.k.ok('getbestblockhash') == tips['koganyd'], 'koganyd back on its tip')
        back = [(ACCEPT, None, n.ok('getbestblockhash')) for n in (self.y, self.k)]
        self.row(stage, 'a start with the old height', (ACCEPT,), back[0], back[1])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--koganyd', required=True)
    ap.add_argument('--ycashd', required=True)
    ap.add_argument('--ycash6-qa', required=True, help="ycash6's qa/rpc-tests (test_framework), read-only")
    ap.add_argument('--yugen-leafverify', required=True, help="ycashd's Yugen verifier helper")
    ap.add_argument('--workdir')
    ap.add_argument('--port-base', type=int, default=36400)
    ap.add_argument('--record')
    ap.add_argument('--no-restart-guard', action='store_true',
                    help='leave the restart leg out (a ycashd without the changed-height guard)')
    args = ap.parse_args(argv)
    fw = Framework(os.path.abspath(args.ycash6_qa))
    run = WithdrawOnly(args, fw)
    failure = None
    try:
        run.run()
    except (km.Failure, km.RpcError, r1.RpcError, AssertionError) as e:
        failure = '%s: %s' % (type(e).__name__, e)
        run.rec['failure'] = failure
    finally:
        if run.procs:
            run.stop()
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
