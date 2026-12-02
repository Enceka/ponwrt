# NPU RAM validation without rebuilding the router image

These helpers attach an NPU binary and optional `mt7915e.ko` to an existing
recovery FIT. They retain the kernel and its built-in initramfs byte for
byte, add a separate uncompressed newc archive, and update the device tree
and FIT hashes. They do not compile a kernel or write a flash partition.

`prepare_npu_ram.py` pins the existing recovery FIT SHA256
`2b6c25629c2aeced9693b18bd6c762ca080b31f91428e3ecd48e66a9e7bc7102`.
Its kernel SHA256 is
`3dbb2b8d06ebb366aa6a9c6c9ed75575dc718e589ba3bb3a78f9871914a4833c`.
The accepted NPU binaries are the queue/length candidate and the opt-in
TDMA enqueue mutex candidate documented in `npu_rx_stall.md`.

The temporary DT disables NAND/ECC and PON, supplies the board's own
read-back 4096-byte MT7916 EEPROM, and sets a unique NPU firmware filename
so the early built-in driver consumes the attachment. Ethernet uses the
provided board MAC instead of unavailable NAND nvmem. The optional module
must match this kernel's ABI and its existing mt76 dependencies.

## Preparation

Use an evidence directory outside the tracked source tree. `ASSETS/etc/`
contains the running router's test configuration and SSH host keys; EEPROM
is passed separately. The resulting FIT contains these secrets and is
created with mode 0600. Keep the assets and FIT private and out of Git.
The image library is the existing HG5585F `live.py` / `tools.image` toolkit.

```sh
python3 prepare_npu_ram.py --image-library IMAGE_LIBRARY \
  --assets ASSETS --eeprom ASSETS/eeprom.bin --mac BOARD_MAC \
  --mt7915-module mt7915e.ko existing-recovery.itb candidate.bin test.itb
python3 npu_ram_boot.py --image-library IMAGE_LIBRARY --ssh SSH_WRAPPER \
  --hold-seconds 1800 test.itb
```

The lifecycle helper checks UART/SSH identity, transfers the FIT over TFTP,
compares its hash in RAM, boots it, and verifies the candidate instructions,
absent MTD devices, 5 GHz AP and fast pipeline. It restarts dnsmasq after
interfaces are ready and checks its DHCP listener. The recovery initramfs
cannot start the usual ujail instance; merely finding a DNS-only dnsmasq
process before interface readiness is insufficient for DHCP service.

The current board layout uses serial `/dev/cu.usbserial-11330`, host TFTP
address `192.168.6.231:1069`, and router address `192.168.6.220` in U-Boot.
The SSH wrapper must bind the independent wired LAN interface so it works
through Wi-Fi association tests. Do not start a second lifecycle helper
while one owns the console. Type `restore` on its stdin to finish early;
otherwise it restores at the hold timeout. Restoration uses SSH reboot,
intercepts U-Boot and issues a volatile `reset`, then verifies NAND boot
and both radio devices. Serial break followed by `b` did not reboot this
board and is not used as the recovery path. Inspect the recorded serial
log if restoration fails.

Allocate a PTY when launching the helper through an execution tool so
stdin remains available. An interrupt also enters its restoration block;
do not terminate it with SIGKILL while it owns a RAM session.

## Traffic and binding evidence

Start an iperf3 server on the selected peer, then run:

```sh
python3 npu_offload_run.py --ssh SSH_WRAPPER --family 4 \
  --source CURRENT_WIFI_ADDRESS --port 55914 --seconds 60 --reverse \
  PEER_ADDRESS NEW_OUTPUT_DIRECTORY
```

The source address must belong to the current Wi-Fi interface. The helper
binds iperf to `en0` by default, saves raw JSON directly to a file, samples
flowtable rules, PPE BND and UNB entries, mt76 learning counters, CPU and
P7/TDMA registers, and counts distinct BND slots for the actual data ports.
Four TCP streams expect eight directional entries. Rule installation and
hardware binding are recorded separately. Partial binding is reported in
`result.json` for diagnosis rather than treated as a successful full-bind
assertion. `--kick-at SECONDS` deauthenticates the selected Mac during a
transfer; `kick.txt` records the event time. Avoid kicking the phone when
its foreground iperf server would stop after disconnection.

For a 2.4 GHz client, pass `--station-interface phy0-ap0 --station MAC`
with that SSID's current private MAC address. The helper checks the
station on the selected AP before starting, records its link rates and
TX retry/failure counters in each snapshot, and saves separate before/after
station views. Both `--kick-at` and `--authorize-cycle-at` target that AP.
A station temporarily absent during a reconnect is retained as diagnostic
text so the transfer can continue to measure recovery.

`--omit 0` includes startup in the reported throughput, useful for an idle
SQM burst regression. The default remains three omitted seconds. Results
also count actual data-direction FIN and UNB slots alongside BND slots,
so a transition out of BND can be inspected separately from initial
learning failure. Full raw snapshots are retained for that diagnosis.
The result also records total and longest consecutive measured intervals
with zero data, excluding omitted startup intervals. Inspect these with
the binding counts when a transfer stalls despite remaining BND.

With mt76 patch 138, write the missing direction's UNB slot index (for
example `0x123`) to `mt76/npu_ppe_watch_hash`. `npu_ppe` then reports
`watch_hash` and cumulative `watch_reason_00` through `watch_reason_1f`.
Take before/after counter differences for that selection; counters do
not reset when the watched slot changes. Write `0xffff` to disable.
This setting selects diagnostics only and does not modify PPE entries.
Use a separate physical peer for bridge tests: the Mac can route traffic
to another of its own IPv6 addresses locally even with `--bind-dev`.

The scripts access only the named P7/TDMA registers and NPU instruction
addresses. Do not dump the switch's whole debugfs register map.
