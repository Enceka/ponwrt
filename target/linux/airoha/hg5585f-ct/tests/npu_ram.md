# NPU RAM validation without rebuilding the router image

These helpers attach an NPU binary and optional `mt7915e.ko` to an existing
recovery FIT. They retain the kernel and its built-in initramfs byte for
byte, add a separate uncompressed newc archive, and update the device tree
and FIT hashes. The default path retains the original kernel. The optional
PPE relink path below replaces one compiled object while retaining the
original embedded root filesystem. Neither path writes a flash partition.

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

## PPE backend relink for a RAM experiment

`relink_ppe_kernel.py` uses the existing kernel's saved link command and
thin archive. It first relinks the unmodified objects and requires the
resulting ARM64 Image to match the pinned recovery kernel byte for byte.
It then temporarily replaces only `airoha_ppe.o`, relinks the candidate,
and restores the original object, symbol maps and intermediate kallsyms
files. The original `.config`, Image, version object and complete embedded
initramfs are checked unchanged. No root filesystem or image target runs.

Run in the Linux build VM, with a PPE object compiled from patches 998-03
and 998-04 using the saved `.airoha_ppe.o.cmd` flags:

```sh
python3 relink_ppe_kernel.py --toolchain TOOLCHAIN_BIN \
  --source-commit COMMIT KERNEL_DIR REPLACEMENT_PPE_OBJECT NEW_OUTPUT_DIR
```

Pass `NEW_OUTPUT_DIR/Image.candidate` and `manifest.json` to
`prepare_npu_ram.py` with `--kernel-image` and `--kernel-manifest`.
Preparation checks the original kernel, candidate hash, ARM64 header,
size bounds, baseline identity and complete embedded initramfs again.
Its manifest distinguishes `kernel_unchanged=false` from
`initramfs_unchanged=true`. The same boot/restore helper handles this FIT.

For deterministic FIN reproduction only, apply `ppe_fin_fault.patch`
after 998-03/04 and compile the PPE object with `-DAIROHA_PPE_FIN_TEST`
and this test directory on the include path. Normal builds omit the
helper. HG5585F CT with its NAND controller disabled gets write-only
`ppe/test_fin` and read-only `ppe/test_fin_rebind`. Injection requires
CAP_NET_ADMIN, a bound TCP five-tuple entry, exact ports, and a matching
installed software L4 flow under the PPE lock. Input is hexadecimal slot,
decimal source port and decimal destination port. It commits FIN and
mirrors FIN into the cached template, reproducing the observed poll state.

Start an upload with one wireless client and a wired peer, then run
`npu_fin_fault_run.py --ssh SSH --source ADDRESS --destination ADDRESS
--port PORT NEW_OUTPUT_DIR`. It records default-off behavior, enables
the opt-in caller, repeats injection, and checks BND recovery plus the
backend commit counter. It restores the original caller parameter.
This instrumented kernel is a temporary test attachment, not a NAND
deployment artifact. See [npu_fin_backend.md](npu_fin_backend.md) for results.

Transfer results include `stream_outages` for each data port as well as
the aggregate zero-data interval. One stalled stream must be investigated
even when other streams keep the aggregate moving. SSH loss or interruption
terminates the helper's owned iperf process and marks the evidence directory
`interrupted.txt`; such a run has no successful result record.
