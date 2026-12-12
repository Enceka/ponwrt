#!/usr/bin/env python3
"""CT wired UDP test: cross 128 candidate rows while a bulk lease is active."""
from contextlib import ExitStack, contextmanager
import json
import re
import select
import struct
import threading
import time

from test_ifc_auto import pressure, traffic
from test_ifc_dual import fresh_ports
from test_ifc_live import check, endpoint, remote, status
from test_ifc_policy import LAN, NAT, WAN, bindings
from test_ifc_vacancy import reading


@contextmanager
def neighbours(ports):
    stop = threading.Event()
    errors = []
    with ExitStack() as stack:
        server = stack.enter_context(endpoint('en4', WAN, 47789))
        dest = server.getsockname()
        clients = [stack.enter_context(endpoint('en6', LAN, p)) for p in ports]
        mapping = {}
        for sock in [server] + clients:
            sock.setblocking(False)
        replies = [0] * len(clients)

        def pump():
            seq = 0
            next_send = time.monotonic()
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    if now >= next_send:
                        for i, client in enumerate(clients):
                            client.sendto(struct.pack('!II', i, seq) + bytes(56), dest)
                        seq += 1
                        next_send = now + .012
                    for sock in select.select([server] + clients, [], [], max(0, next_send - time.monotonic()))[0]:
                        while True:
                            try:
                                data, peer = sock.recvfrom(128)
                            except BlockingIOError:
                                break
                            i, n = struct.unpack('!II', data[:8])
                            check(data[8:] == bytes(56) and n < seq and i < len(clients), 'bad payload')
                            if sock is server:
                                check(peer[0] == NAT and mapping.setdefault(i, peer[1]) == peer[1], 'bad NAT')
                                server.sendto(data, peer)
                            else:
                                check(sock is clients[i] and peer == dest, 'bad echo')
                                replies[i] += 1
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield mapping, replies, errors
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def run():
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    records = remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                     "/proc/net/nf_conntrack")
    busy = set(map(int, re.findall(r'\bsport=(\d+)', records)))
    ports = [p for p in range(48000, 49000) if p not in busy][:80]
    check(len(ports) == 80, 'need 80 fresh ports')
    seed = fresh_ports(records)
    owned = False
    phase = 'warmup'
    generation = prev = None
    stable = 0
    with ExitStack() as stack:
        flows = [stack.enter_context(traffic(p, server_port=47787+i)) for i, (p, _) in enumerate(seed)]
        start = time.monotonic()
        try:
            while time.monotonic() - start < 45:
                time.sleep(.22)
                flags, report, *lines = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                                               "{ grep ' BND .*10[.]10[.]20[.]2:4778[789]' entries || :; }").splitlines()
                r = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if generation is None:
                    generation = sqm['config_gen']
                check(sqm['active'] and not sqm['game_active'] and not sqm['auto_demote_en'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == (20000, 300000) and not sqm['meter_pending'] and
                      sqm['active_gen'] == sqm['config_gen'] == generation and not sqm['foe_rewrite_fail'] and
                      not sqm['meter_prog_fail'], 'unexpected SQM profile')
                check(r['ready'] and not r['isolated'] and r['failures'] == base['failures'] and
                      not any(f[3] for f in flows), 'CT or echo failure')
                pairs = [bindings(lines, p, f[2][0][1], 47787+i) if f[2] else {}
                         for i, ((p, _), f) in enumerate(zip(seed, flows))]
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in pairs)
                if phase == 'limit':
                    check(not errors and pressure(sqm, 'up'), 'echo error or lost pressure')
                    extra = [bindings(lines, port, mapping[i], 47789) if i in mapping else {}
                             for i, port in enumerate(ports)]
                    check(all((b['qid'], b['meter']) == (3, 127) for pair in extra for b in pair.values()),
                          'neighbour demotion')
                    r.update(bound=sum(len(pair) == 2 for pair in extra), min_replies=min(replies))
                r.update(phase=phase, elapsed=round(time.monotonic()-start, 3), pairs=pairs, tx=sqm['wan_tx_kbps'])
                print(json.dumps(r), flush=True)
                if phase == 'warmup':
                    stable = stable + 1 if normal and pairs == prev else 0
                    prev = pairs
                    check(r['elapsed'] < 12, 'missing stable binding')
                    if stable >= 3:
                        remote('echo 13 >ifc_test')
                        owned = True
                        flows[0][0].set()
                        phase = 'bulk'
                    continue
                if phase == 'bulk':
                    check(r.get('scheduler') == 1 and r['rejected'] == base['rejected'], 'lost scheduler')
                    if (r['active'] and r['groups'] == 2 and 'up' in pairs[0] and pressure(sqm, 'up') and
                            (pairs[0]['up']['qid'], pairs[0]['up']['meter']) == (1, 66) and
                            any(reading(r, suffix, pairs[0]['up'], 2) for suffix in ('', '2'))):
                        mapping, replies, errors = stack.enter_context(neighbours(ports))
                        phase = 'limit'
                    continue
                if not r.get('overflow'):
                    check(r.get('scheduler') == 1, 'unexpected stop')
                    continue
                check(r['overflow'] == 1 and r['rejected'] == base['rejected'] + 1 and
                      not any(r[k] for k in ('active', 'arming', 'scheduler', 'decision', 'decision2',
                                             'eligible', 'measured', 'waiting')), 'unsafe overflow')
                if not normal or r['bound'] < 65 or r['min_replies'] < 100:
                    continue
                observer = json.loads(remote('ubus call luci.airoha_npu getSqmStatus'))['ifc_observer']
                check(observer['overflow'] == 1 and not observer['active'] and
                      all(group[k] is None for group in (observer, observer['second']) for k in ('qid', 'kbps')),
                      'stale RPC result')
                break
            else:
                raise RuntimeError('timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    print(json.dumps(dict(passed=True, bound=r['bound'], min_replies=r['min_replies'], observer=observer)))


if __name__ == '__main__':
    run()
