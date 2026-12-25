#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""The parameters of the post-quantum features of beta7 on a ycashd and a koganyd, on regtest.

    python crates/kogany-rpc/qa/pq_features_mixed.py --koganyd <koganyd> --ycash6-bin <directory of ycashd>
        [--workdir DIR] [--keep]

PQREADY at 16, first use at H = 30 (ycash6 doc/pqready.md, "The post-quantum features of 6.25.0-beta7").

    start-up  the wrong combinations are refused by both nodes, with one text
    object    `getblockchaininfo.pqfeatures`, field by field and in order, and `protocolversion`: equal at every
              tip from 14 to H + 1, for four sets of options, one of them without PQREADY
    peers     each node in turn asks 270400 from H on, and the other advertises 270300: connected at tip H - 2;
              at tip H - 1 it is disconnected, and stays out whichever node dials; after a reorganisation to
              H - 2 it is a peer again. The blocks from H on are accepted by both

Stdlib only.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rpc_ycash_parity import NUPARAMS, Node, start_zakurad, stop, wait_up, zakurad_toml  # noqa: E402

PQREADY_BRANCH_ID = '50515231'
PQ, H = 16, 30
MINER = 'smNJv8yYiY2tiqGdSvtrdMt6Rib5HwQ7Xr5'
CONFLICT = 'requires PQREADY active at or below it'
KEYS = {'bonsai': ('-pqbonsaiheight', 'pq_bonsai_height'),
        'use': ('-pqfeaturesuseheight', 'pq_features_use_height'),
        'version': ('-pqfeaturesprotocolversion', 'pq_features_protocol_version')}


class Failure(Exception):
    pass


def check(ok, what):
    if not ok:
        raise Failure(what)
    print('  ok  ' + what, flush=True)


def wait_for(what, condition, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return
        time.sleep(0.5)
    raise Failure('not reached in %d s: %s' % (seconds, what))


class Pair:
    """A ycashd and a koganyd, each with its own options ({'pq', 'bonsai', 'use', 'version'})."""

    def __init__(self, args, name, base):
        self.args, self.dir = args, os.path.join(args.workdir, name)
        os.makedirs(self.dir)
        self.y_port, self.y_rpc, self.k_port, self.k_rpc, self.k_v2 = range(base, base + 5)
        self.y, self.k = Node('ycashd', self.y_rpc, 'u:p'), Node('koganyd', self.k_rpc)
        self.procs = []

    def ycashd(self, options):
        datadir = os.path.join(self.dir, 'ycashd')
        os.makedirs(datadir, exist_ok=True)
        with open(os.path.join(datadir, 'ycash.conf'), 'w', encoding='utf-8') as f:
            f.write('regtest=1\nshowmetrics=0\nrpcuser=u\nrpcpassword=p\nport=%d\nrpcport=%d\nlistenonion=0\n'
                    % (self.y_port, self.y_rpc))
        argv = [os.path.join(self.args.ycash6_bin, 'ycashd'), '-datadir=' + datadir, '-discover=0', '-connect=0',
                '-listen=1', '-debug=net', '-i-am-aware-zcashd-will-be-replaced-by-zebrad-and-zallet-in-2025']
        argv += ['-nuparams=%s:1' % b for b in NUPARAMS]
        if options.get('pq') is not None:
            argv.append('-nuparams=%s:%d' % (PQREADY_BRANCH_ID, options['pq']))
        argv += ['%s=%d' % (KEYS[key][0], options[key]) for key in KEYS if options.get(key) is not None]
        with open(os.path.join(self.dir, 'ycashd.out'), 'a', encoding='utf-8') as log:
            self.procs.append(subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT))
        return self.procs[-1]

    def koganyd(self, options):
        extra = [] if options.get('pq') is None else ['PQReady = %d' % options['pq']]
        extra += ['%s = %d' % (KEYS[key][1], options[key]) for key in KEYS if options.get(key) is not None]
        toml = zakurad_toml(self.dir, self.k_port, self.k_rpc, self.k_v2, MINER)
        toml = toml.replace('Canopy = 1', '\n'.join(['Canopy = 1'] + extra))
        # One address dials again and again; without this the limit per address refuses it, not the version.
        toml = toml.replace('p2p_stack = "legacy"', 'p2p_stack = "legacy"\nmax_connections_per_ip = 100')
        toml = toml.replace('filter = "info"', 'filter = "info,zakura_network::peer=debug,zakura_network::peer_set::driver=debug"')
        self.procs.append(start_zakurad(self.args.koganyd, self.dir, toml))
        return self.procs[-1]

    def start(self, y_options, k_options):
        py, pk = self.ycashd(y_options), self.koganyd(k_options)
        wait_up(self.y, py, 'ycashd')
        wait_up(self.k, pk, 'koganyd')

    def stop(self):
        for proc in self.procs:
            stop(proc)

    def output(self, name):
        with open(os.path.join(self.dir, name), encoding='utf-8', errors='replace') as f:
            return f.read()

    def mine(self):
        """One block of ycashd's, given to koganyd by hand: the peers do not matter."""
        block = self.y.ok('generate', 1)[0]
        raw = self.y.ok('getblock', block, 0)
        if self.k.ok('getbestblockhash') != block:
            answer = self.k.ok('submitblock', raw)
            if answer not in (None, 'duplicate', 'duplicate-inconclusive'):
                raise Failure('koganyd refuses block %s: %r' % (block, answer))
        wait_for('one tip', lambda: self.k.ok('getbestblockhash') == block)


def refusals(args):
    print('start-up')
    cases = [({'pq': PQ, 'use': PQ - 1}, 'The first-use height of the post-quantum features ' + CONFLICT),
             ({'pq': PQ, 'use': 1}, 'The first-use height of the post-quantum features ' + CONFLICT),
             ({'use': H}, 'The first-use height of the post-quantum features ' + CONFLICT),
             ({'pq': PQ, 'bonsai': PQ - 1}, 'The Bonsai height ' + CONFLICT),
             ({'pq': PQ, 'bonsai': 0}, 'The Bonsai height ' + CONFLICT),
             ({'bonsai': H}, 'The Bonsai height ' + CONFLICT),
             ({'pq': PQ, 'bonsai': PQ - 1, 'use': PQ - 1}, 'The Bonsai height ' + CONFLICT)]
    for i, (options, text) in enumerate(cases):
        pair = Pair(args, 'refused-%d' % i, args.port_base)
        try:
            for proc, out in ((pair.ycashd(options), 'ycashd.out'), (pair.koganyd(options), 'zakurad.out')):
                try:
                    code = proc.wait(120)
                except subprocess.TimeoutExpired as exc:
                    raise Failure('%s started with %r' % (out, options)) from exc
                check(code != 0 and text in pair.output(out), '%s refuses %r: %s' % (out.split('.')[0], options, text))
        finally:
            pair.stop()


def objects(args):
    print('object')
    full = {'pq': PQ, 'bonsai': PQ + 2, 'use': H, 'version': 270400}
    sets = [('full', full, 270400, 270400), ('no first use', dict(full, use=0), 0, 270400),
            ('no version', dict(full, version=0), 0, 270200), ('no PQREADY', {'version': 270400}, None, 270400)]
    for i, (name, options, minimum, version) in enumerate(sets):
        pair = Pair(args, 'object-%d' % i, args.port_base + 10)
        try:
            pair.start(options, options)
            seen = set()
            while pair.y.ok('getblockcount') <= H:
                pair.mine()
                height = pair.y.ok('getblockcount')
                if height < 14:
                    continue
                infos = [node.ok('getblockchaininfo') for node in (pair.y, pair.k)]
                y, k = [json.dumps(info.get('pqfeatures')) for info in infos]
                if y != k:
                    raise Failure('%s, tip %d: pqfeatures %s on ycashd, %s on koganyd' % (name, height, y, k))
                if (infos[0].get('pqfeatures') or {}).get('peerminimum') != minimum:
                    raise Failure('%s, tip %d: %s, expected peerminimum %r' % (name, height, y, minimum))
                seen.add(y)
            check(True, '%s: pqfeatures equal at tips 14 to %d: %s' % (name, H + 1, ' / '.join(sorted(seen))))
            for node in (pair.y, pair.k):
                got = [node.ok(call).get('protocolversion') for call in ('getinfo', 'getnetworkinfo')]
                check(got == [version, version], '%s: %s protocolversion %r' % (name, node.name, got))
        finally:
            pair.stop()


def peers(args, asking):
    """`asking` ('koganyd' or 'ycashd') has the first-use height; the other advertises 270300."""
    print('peers, %s asks' % asking)
    pair = Pair(args, 'peers-' + asking, args.port_base + (20 if asking == 'ycashd' else 30))
    normal, older = {'pq': PQ, 'use': H, 'version': 270400}, {'pq': PQ, 'version': 270300}
    y, k = pair.y, pair.k
    to_kogany, to_ycashd = '127.0.0.1:%d' % pair.k_port, '127.0.0.1:%d' % pair.y_port

    def dial():
        y.call('addnode', to_kogany, 'onetry')

    def connected():
        return len([p for p in y.ok('getpeerinfo') if p['version'] in (270300, 270400) and p.get('subver')]) > 0

    def dial_until_connected():
        def attempt():
            if not connected():
                dial()
                time.sleep(2)
            return connected()
        wait_for('ycashd and koganyd connected', attempt)

    try:
        pair.start(normal if asking == 'ycashd' else older, normal if asking == 'koganyd' else older)
        for _ in range(H - 2):
            pair.mine()
        dial_until_connected()
        time.sleep(5)
        check(connected(), 'tip H - 2: connected')
        pair.mine()
        check(y.ok('getblockcount') == H - 1, 'tip H - 1')
        wait_for('disconnected at tip H - 1', lambda: not connected(), 150)
        check(True, 'tip H - 1: disconnected')
        k.call('addnode', to_ycashd, 'add')
        for _ in range(5):
            dial()
            time.sleep(2)
            check(not connected(), 'tip H - 1: a new connection is refused')
        if asking == 'koganyd':
            lines = [line for line in re.sub(r'\x1b\[[0-9;]*m', '', pair.output('zakurad.out')).splitlines()
                     if 'disconnecting from peer with obsolete network protocol version' in line
                     and 'remote.version=Version(270300) min_version=Version(270400)' in line]
            for kind in ('In', 'Out'):
                check(any('connection_kind="%s"' % kind in line for line in lines),
                      'koganyd names the obsolete version of an %sbound peer' % kind.lower())
        else:
            check('using obsolete version 270300; disconnecting' in pair.output('ycashd/regtest/debug.log'),
                  'ycashd names the obsolete version')
        for _ in range(3):
            pair.mine()
        check(y.ok('getblockcount') == H + 2, 'both nodes hold the blocks from H on')
        back = y.ok('getblockhash', H - 1)
        for node in (y, k):
            node.ok('invalidateblock', back)
        wait_for('both at H - 2', lambda: [n.ok('getblockcount') for n in (y, k)] == [H - 2, H - 2])
        dial_until_connected()
        check(connected(), 'back at tip H - 2: a peer again')
    finally:
        pair.stop()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--koganyd', required=True)
    parser.add_argument('--ycash6-bin', required=True)
    parser.add_argument('--workdir')
    parser.add_argument('--port-base', type=int, default=31300)
    parser.add_argument('--keep', action='store_true')
    args = parser.parse_args(argv)
    args.workdir = args.workdir or tempfile.mkdtemp(prefix='pq-features-mixed-')
    os.makedirs(args.workdir, exist_ok=True)
    try:
        refusals(args)
        objects(args)
        peers(args, 'koganyd')
        peers(args, 'ycashd')
    except Failure as exc:
        print('FAIL: %s\n(logs: %s)' % (exc, args.workdir))
        return 1
    if not args.keep:
        shutil.rmtree(args.workdir)
    print('PASS: the parameters of the post-quantum features are equal on ycashd and koganyd')
    return 0


if __name__ == '__main__':
    sys.exit(main())
