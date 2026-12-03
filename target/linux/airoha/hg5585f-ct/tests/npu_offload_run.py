"""Run one iperf transfer with actual data-direction PPE and P7 evidence."""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path


SNAPSHOT = ('cat /proc/net/nf_flowtable_hw; cat /sys/kernel/debug/ppe/bind; '
            'cat /sys/kernel/debug/ppe/entries; '
            'cat /sys/kernel/debug/ieee80211/phy1/mt76/npu_rx; '
            'cat /sys/kernel/debug/ieee80211/phy1/mt76/npu_ppe 2>/dev/null; '
            'head -1 /proc/stat; devmem 0x1fb5016c; '
            'devmem 0x1fb50818; devmem 0x1fb5081c')


class LiveStreams:
    def __init__(self, threshold):
        self.threshold = threshold
        self.data = dict(intervals=[])
        self.consecutive = {}
        self.reported = set()
        self.last_data = {}
        self.pending = ''

    def consume(self, text):
        self.pending += text
        lines = self.pending.split('\n')
        self.pending = lines.pop()
        alerts = []
        for line in lines:
            if not line.strip():
                continue
            event = json.loads(line)
            value = event['data']
            if event['event'] == 'start':
                self.data['start'] = value
            elif event['event'] == 'end':
                self.data['end'] = value
            elif event['event'] == 'error':
                self.data['error'] = value
            elif event['event'] == 'interval':
                self.data['intervals'].append(value)
                for stream in value['streams']:
                    socket_id = stream['socket']
                    if stream.get('omitted', value['sum'].get('omitted', False)):
                        continue
                    if stream['bytes']:
                        self.consecutive[socket_id] = 0
                        self.reported.discard(socket_id)
                        self.last_data[socket_id] = stream.copy()
                        continue
                    self.consecutive[socket_id] = (
                        self.consecutive.get(socket_id, 0) + stream['seconds'])
                    if (self.consecutive[socket_id] >= self.threshold and
                            socket_id not in self.reported):
                        ports = {item['socket']: item['local_port']
                                 for item in self.data['start']['connected']}
                        alerts.append(dict(socket=socket_id, local_port=ports[socket_id],
                                           zero_seconds=self.consecutive[socket_id],
                                           interval_end=stream['end'],
                                           last_data_interval=self.last_data.get(socket_id),
                                           stalled_interval=stream.copy()))
                        self.reported.add(socket_id)
        return alerts


def board(ssh, command):
    return subprocess.check_output([str(ssh), command], text=True, timeout=15)


def cpu_values(text):
    return list(map(int, text.strip().split()[1:]))


def stream_outages(data):
    streams = {stream['socket']: dict(local_port=stream['local_port'],
               zero_data_seconds=0, longest_zero_data_seconds=0)
               for stream in data['start']['connected']}
    consecutive = {socket_id: 0 for socket_id in streams}
    for interval in data['intervals']:
        for stream in interval['streams']:
            if stream.get('omitted', interval['sum'].get('omitted', False)):
                continue
            socket_id = stream['socket']
            if stream['bytes']:
                consecutive[socket_id] = 0
                continue
            duration = stream['seconds']
            consecutive[socket_id] += duration
            streams[socket_id]['zero_data_seconds'] += duration
            streams[socket_id]['longest_zero_data_seconds'] = max(
                streams[socket_id]['longest_zero_data_seconds'], consecutive[socket_id])
    return list(streams.values())


def stream_tcp_metrics(data):
    results = []
    for connection in data['start']['connected']:
        intervals = [stream for interval in data['intervals']
                     for stream in interval['streams']
                     if stream['socket'] == connection['socket'] and not
                     stream.get('omitted', interval['sum'].get('omitted', False))]
        windows = [stream['snd_cwnd'] for stream in intervals
                   if stream.get('snd_cwnd', -1) >= 0]
        retransmits = [stream['retransmits'] for stream in intervals
                       if stream.get('retransmits', -1) >= 0]
        results.append(dict(
            local_port=connection['local_port'],
            retransmits=sum(retransmits) if retransmits else None,
            min_snd_cwnd=min(windows) if windows else None,
            zero_snd_cwnd_seconds=sum(stream['seconds'] for stream in intervals
                                     if stream.get('snd_cwnd') == 0)))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh', type=Path, required=True)
    parser.add_argument('--interface', default='en0')
    parser.add_argument('--source')
    parser.add_argument('--family', choices=('4', '6'), default='6')
    parser.add_argument('--port', type=int, default=5201)
    parser.add_argument('--streams', type=int, default=4)
    parser.add_argument('--seconds', type=int, default=30)
    parser.add_argument('--omit', type=int, default=3)
    parser.add_argument('--stall-seconds', type=float,
                        help='capture TCP/PPE evidence after a per-stream zero-data interval; '
                             'requires iperf3 --json-stream')
    parser.add_argument('--reverse', action='store_true')
    parser.add_argument('--kick-at', type=int)
    parser.add_argument('--authorize-cycle-at', type=int)
    parser.add_argument('--station', default='66:e2:9f:68:af:00')
    parser.add_argument('--station-interface', default='phy1-ap0')
    parser.add_argument('peer')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.seconds < 12 or args.streams < 1:
        parser.error('use at least 12 seconds and one stream')
    if args.omit < 0:
        parser.error('omit must be nonnegative')
    if args.stall_seconds is not None and not 0 < args.stall_seconds <= args.seconds:
        parser.error('stall threshold must be positive and within the transfer duration')
    for event_time in (args.kick_at, args.authorize_cycle_at):
        if event_time is not None and not 0 <= event_time < args.seconds:
            parser.error('event times must be within the transfer duration')
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', args.station):
        parser.error('invalid station address')
    if not re.fullmatch(r'phy[0-9]+-ap[0-9]+', args.station_interface):
        parser.error('invalid AP station interface')
    phy = args.station_interface.split('-')[0]
    station_command = f'iw dev {args.station_interface} station get {args.station}'
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'station-before.txt').write_text(board(args.ssh, station_command))
    command = ['iperf3', '-' + args.family, '-c', args.peer, '--bind-dev', args.interface,
               '-p', str(args.port), '-P', str(args.streams), '-t', str(args.seconds),
               '-O', str(args.omit), '-J']
    if args.reverse:
        command.append('-R')
    if args.source:
        command.extend(['-B', args.source])
    initial = board(args.ssh, 'cat /proc/sys/kernel/random/boot_id; head -1 /proc/stat')
    (args.output / 'initial.txt').write_text(initial)
    monitor = LiveStreams(args.stall_seconds) if args.stall_seconds is not None else None
    output_path = args.output / ('iperf-stream.jsonl' if monitor else 'iperf.json')
    if monitor:
        command.remove('-J')
        command.extend(['--json-stream', '--forceflush'])
    output_stream = output_path.open('w')
    live_reader = output_path.open() if monitor else None
    error_stream = (args.output / 'iperf.stderr').open('w')
    process = subprocess.Popen(command, stdout=output_stream, stderr=error_stream, text=True)
    started = time.monotonic()
    next_sample = started + 5
    kicked = False
    authorization_cycled = False
    samples = []
    stalls = []

    def observe_intervals():
        if not monitor:
            return
        for alert in monitor.consume(live_reader.read()):
            alert['elapsed_seconds'] = time.monotonic() - started
            prefix = args.output / f'stall-{len(stalls):03d}'
            prefix.with_suffix('.json').write_text(json.dumps(alert, indent=2) + '\n')
            tcp = subprocess.check_output(['netstat', '-anv', '-p', 'tcp'], text=True,
                                          timeout=10)
            prefix.with_suffix('.tcp.txt').write_text('\n'.join(
                line for line in tcp.splitlines()
                if f'.{args.port} ' in line and 'iperf3:' in line) + '\n')
            evidence = board(args.ssh, SNAPSHOT + '; conntrack -L -p tcp 2>/dev/null; '
                             'echo FIN_REBINDS; '
                             'cat /sys/kernel/debug/ppe/test_fin_rebind 2>/dev/null || :')
            prefix.with_suffix('.board.txt').write_text(evidence)
            stalls.append(alert)
            print(json.dumps(dict(stall=alert)), flush=True)

    try:
        while process.poll() is None:
            observe_intervals()
            now = time.monotonic()
            if (args.authorize_cycle_at is not None and not authorization_cycled and
                    now - started >= args.authorize_cycle_at):
                command = f'/tmp/sta_authorize {args.station_interface} {args.station}'
                event = board(args.ssh, f'trap "{command} on" EXIT; '
                              f'{command} off && {command} on || exit 1; '
                              f'cat /sys/kernel/debug/ieee80211/{phy}/'
                              f'netdev:{args.station_interface}/'
                              f'stations/{args.station}/agg_status')
                (args.output / 'authorize-cycle.txt').write_text(
                    f'elapsed_seconds={time.monotonic() - started:.3f}\n' + event)
                authorization_cycled = True
            if args.kick_at is not None and not kicked and now - started >= args.kick_at:
                kick = board(args.ssh, f'ubus call hostapd.{args.station_interface} del_client '
                             "'{\"addr\":\"" + args.station +
                             '\",\"reason\":3,\"deauth\":true,\"ban_time\":0}' + "'")
                (args.output / 'kick.txt').write_text(
                    f'elapsed_seconds={time.monotonic() - started:.3f}\n' + kick)
                kicked = True
            if now >= next_sample:
                text = board(args.ssh, SNAPSHOT + '; ' + station_command + ' 2>&1 || :')
                (args.output / f'snapshot-{len(samples)}.txt').write_text(text)
                samples.append(text)
                next_sample = now + min(28, max(5, args.seconds // 5))
            if now - started > args.seconds + args.omit + 40:
                raise RuntimeError('iperf transfer exceeded its timeout')
            time.sleep(.2)
        observe_intervals()
    except BaseException as error:
        (args.output / 'interrupted.txt').write_text(
            f'elapsed_seconds={time.monotonic() - started:.3f}\n{type(error).__name__}: {error}\n')
        raise
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        output_stream.close()
        error_stream.close()
        if live_reader:
            live_reader.close()
    if monitor:
        with output_path.open() as finished:
            monitor = LiveStreams(args.stall_seconds)
            monitor.consume(finished.read())
        if monitor.pending.strip() or 'end' not in monitor.data:
            raise ValueError('iperf streaming output is incomplete')
        (args.output / 'iperf.json').write_text(json.dumps(monitor.data) + '\n')
    stdout = (args.output / 'iperf.json').read_text()
    final = board(args.ssh, 'cat /proc/sys/kernel/random/boot_id; head -1 /proc/stat; '
                  'devmem 0x1fb5016c; devmem 0x1fb50818; devmem 0x1fb5081c')
    (args.output / 'final.txt').write_text(final)
    (args.output / 'station-after.txt').write_text(
        board(args.ssh, station_command + ' 2>&1 || :'))
    data = json.loads(stdout)
    if data.get('error'):
        raise RuntimeError(data['error'])
    ports = [stream['local_port'] for stream in data['start']['connected']]
    observed = []
    finished = []
    unbound = []
    for text in samples:
        slots = {state: set() for state in ('BND', 'FIN', 'UNB')}
        for line in text.splitlines():
            match = re.match(r'^([0-9a-f]+) (BND|FIN|UNB) ', line)
            if not match:
                continue
            if any(re.search(rf':{port}(?:->|\s)', line) for port in ports) and f':{args.port}' in line:
                slots[match[2]].add(match[1])
        observed.append(len(slots['BND']))
        finished.append(len(slots['FIN']))
        unbound.append(len(slots['UNB']))
    before = cpu_values(initial.splitlines()[1])
    after = cpu_values(final.splitlines()[1])
    delta = [new - old for old, new in zip(before, after)]
    zero_seconds = 0
    longest_zero_seconds = 0
    consecutive_zero_seconds = 0
    for interval in data['intervals']:
        summary = interval['sum']
        if summary.get('omitted', False):
            continue
        if summary['bytes'] == 0:
            consecutive_zero_seconds += summary['seconds']
            zero_seconds += summary['seconds']
            longest_zero_seconds = max(longest_zero_seconds, consecutive_zero_seconds)
        else:
            consecutive_zero_seconds = 0
    result = dict(peer=args.peer, reverse=args.reverse, seconds=args.seconds,
                  omit_seconds=args.omit,
                  streams=args.streams, mbps=data['end']['sum_received']['bits_per_second'] / 1e6,
                  cpu_pct=100 * (1 - (delta[3] + delta[4]) / sum(delta)),
                  data_bnd_slots=observed, data_fin_slots=finished,
                  data_unb_slots=unbound, expected_bnd_slots=args.streams * 2,
                  same_boot=initial.splitlines()[0] == final.splitlines()[0],
                  final_p7=final.splitlines()[2], kick_sent=kicked,
                  authorization_cycled=authorization_cycled,
                  zero_data_seconds=zero_seconds,
                  longest_zero_data_seconds=longest_zero_seconds,
                  live_stalls=stalls,
                  stream_tcp_metrics=stream_tcp_metrics(data),
                  stream_outages=stream_outages(data))
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    main()
