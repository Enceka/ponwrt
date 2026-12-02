"""Boot a checked NPU RAM attachment and restore the installed system on exit."""

import argparse
import hashlib
import json
import select
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-library', type=Path, required=True)
    parser.add_argument('--ssh', type=Path, required=True)
    parser.add_argument('--serial', default='/dev/cu.usbserial-11330')
    parser.add_argument('--hold-seconds', type=int, default=900)
    parser.add_argument('fit', type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.image_library.resolve()))
    import live
    from tools import image

    data = args.fit.read_bytes()
    manifest = json.loads(args.fit.with_suffix('.json').read_text())
    live.require(hashlib.sha256(data).hexdigest() == manifest['fit_sha256'], 'FIT checksum')
    fit = image.Fit(data)
    image.verify_fit_hashes(fit)
    kernel = fit.root.child('images').child('kernel-1').properties['data']
    live.require(hashlib.sha256(kernel).hexdigest() == manifest['kernel_sha256'], 'kernel checksum')
    ssh = [str(args.ssh.resolve())]
    initial = subprocess.check_output(ssh + ['cat /proc/sys/kernel/random/boot_id'], timeout=10).strip()
    record = live.Recording(args.fit.parent / ('npu-ram-board-' + str(time.time_ns())))
    console = live.SerialConsole(args.serial, record)
    server = None
    entered = False
    try:
        console.write(b'\r')
        console.read(.3)
        console.write(b"\x15printf 'NPU_UART:'; cat /proc/sys/kernel/random/boot_id\r")
        identity = live.visible(console.read(1))
        live.require(b'NPU_UART:' + initial in identity, 'serial identity')
        server = live.start_tftp(dict(host_ip='192.168.6.231', host='192.168.6.220',
                                     tftp_port=1069), {'name': args.fit.name}, data, record, 200)
        entered = True
        live.enter_uboot(console, SimpleNamespace(ssh=ssh), record)
        live.uboot_command(console, 'setenv ipaddr 192.168.6.220')
        live.uboot_command(console, 'setenv netmask 255.255.255.0')
        reply = live.uboot_command(console,
            f'tftpboot 0x90000000 192.168.6.231:1069:{args.fit.name}', 90)
        live.require(server.finished.wait(4) and server.result and not server.error and
                     f'Bytes transferred = {len(data)} '.encode() in reply, 'RAM transfer')
        reply = live.uboot_command(console, f'hash sha256 0x90000000 0x{len(data):x}', 20)
        live.require(live.serial_hash_matches(reply, manifest['fit_sha256']), 'board RAM checksum')
        console.write(b'\x15bootm 0x90000000\r')
        deadline = time.monotonic() + 120
        next_probe = time.monotonic() + 25
        ready = False
        while time.monotonic() < deadline:
            console.read(.5)
            if time.monotonic() < next_probe:
                continue
            probe = subprocess.run(ssh + [
                'cat /proc/sys/kernel/random/boot_id; cat /etc/npu-ram-test.json; '
                'cat /proc/mtd; iw dev; devmem 0x84007ff8; devmem 0x84008dd0; '
                'devmem 0x8403f000; devmem 0x8403f040; '
                'sha256sum /lib/modules/6.18.60/mt7915e.ko; '
                'devmem 0x1fb5016c; dmesg | grep "NPU RX (98K)"'],
                capture_output=True, timeout=12)
            next_probe = time.monotonic() + 5
            if probe.returncode:
                continue
            if initial in probe.stdout:
                continue
            record.save('ram-preflight.txt', probe.stdout + probe.stderr)
            lines = probe.stdout.splitlines()
            live.require(not any(line.startswith(b'mtd') for line in lines), 'NAND must be absent')
            live.require(manifest['firmware_sha256'].encode() in probe.stdout, 'RAM manifest')
            if 'mt7915_module_sha256' in manifest:
                live.require(manifest['mt7915_module_sha256'].encode() in probe.stdout,
                             'RAM mt7915 module checksum')
            live.require(b'0x00979223' in probe.stdout and b'0x0230000F' in probe.stdout,
                         'queue-order instructions')
            if manifest['firmware_sha256'].startswith('c2ac0920'):
                live.require(b'0x000012B7' in probe.stdout and b'0x0FF0000F' in probe.stdout,
                             'mutex candidate instructions')
            if b'channel 36 (' not in probe.stdout or b'fast_pipeline=1' not in probe.stdout:
                continue
            ready = True
            break
        live.require(ready, 'RAM network preflight timed out; inspect serial.log')
        setup = subprocess.run(ssh + [
            f'date -u -s @{int(time.time())}; '
            '/etc/init.d/dnsmasq stop; '
            'killall dnsmasq 2>/dev/null; '
            'for retry in 1 2 3 4 5; do pidof dnsmasq >/dev/null || break; sleep 1; done; '
            'config=$(ls /var/etc/dnsmasq.conf.* | head -1); '
            'test -n "$config" && /usr/sbin/dnsmasq -C "$config" '
            '-x /var/run/dnsmasq/npu-ram.pid; '
            'netstat -ulnp | grep -E "0.0.0.0:67[[:space:]]"'], capture_output=True, timeout=15)
        record.save('ram-dhcp-start.txt', setup.stdout + setup.stderr)
        live.require(setup.returncode == 0, 'RAM DHCP startup')
        record.event('RAM_READY: candidate instructions, NAND absent, 5 GHz and SSH verified')
        deadline = time.monotonic() + args.hold_seconds
        while time.monotonic() < deadline:
            console.read(.5)
            readable, unused_write, unused_error = select.select([sys.stdin], [], [], 0)
            if readable:
                command = sys.stdin.readline()
                if command.strip() == 'restore':
                    break
            if live.has_prompt(console.read(.05)):
                raise RuntimeError('RAM boot unexpectedly returned to U-Boot')
    finally:
        try:
            if entered:
                record.event('Restoring installed system through volatile U-Boot reset')
                live.enter_uboot(console, SimpleNamespace(ssh=ssh), record,
                                 serial_reboot=False)
                console.write(b'\x15reset\r')
                deadline = time.monotonic() + 150
                restored = False
                next_probe = time.monotonic() + 25
                while time.monotonic() < deadline:
                    console.read(.5)
                    if time.monotonic() < next_probe:
                        continue
                    probe = subprocess.run(ssh + [
                        'cat /proc/sys/kernel/random/boot_id; cat /proc/mtd; '
                        'test ! -f /etc/npu-ram-test.json || exit 1; iw dev; '
                        'test -d /sys/class/ieee80211/phy0 && '
                        'test -d /sys/class/ieee80211/phy1 && '
                        'cat /sys/class/net/br-lan/address'], capture_output=True, timeout=12)
                    next_probe = time.monotonic() + 5
                    if probe.returncode == 0 and b'mtd0:' in probe.stdout and b'channel 36 (' in probe.stdout:
                        record.save('restored.txt', probe.stdout + probe.stderr)
                        restored = True
                        break
                live.require(restored, 'installed network restoration needs serial inspection')
                record.event('RESTORED: installed NAND system, SSH and both radios')
        finally:
            if server:
                server.stop()
                server.join(3)
            console.close()
            record.close()
            print(record.directory, flush=True)


if __name__ == '__main__':
    main()
