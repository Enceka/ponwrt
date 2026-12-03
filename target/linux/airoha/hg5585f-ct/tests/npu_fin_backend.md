# Guarded TCP FIN revalidation

An active TCP flow was observed in hardware FIN while still transferring
payload. The previous mt76 experiment widened the receive reason gate,
but cached `e->data.ib1` also contained FIN, so recommitting it retained
that state. Withdrawing the exact original conntrack tuple restored BND
within 3.4 seconds in the measured case.

The source correction consists of these three patches:

| Patch | Function |
| --- | --- |
| `998-03-net-airoha-reset-cached-state-before-rebinding-flow.patch` | Restore BIND before recommitting a matching installed software flow |
| `998-04-net-airoha-revalidate-live-tcp-data-in-fin-state.patch` | Implement the existing reason-aware backend callback with hardware state and packet checks |
| mt76 `140-mt76-mt7915-request-guarded-fin-revalidation.patch` | Submit authorized AP station reason `0x10` events, with a default-off parameter |

The backend takes `ppe_lock`, reads the current slot and requires FIN,
TCP, an IPv4 HNAPT or IPv6 five-tuple entry, and matching packet addresses
and ports. It accepts ACK payload with no SYN, FIN or RST. ACK-only,
fragments, IPv6 extension headers, VLAN frames, invalid header lengths,
truncation and tuple mismatches are rejected. A matching installed
software flow of the same packet type is required. Bridge subflows are
neither removed nor created by this request. Existing per-slot learning
throttling and normal reason `0x0f` handling remain in place.

The mt76 parameter is `npu_fin_relearn`, initially false. Debugfs
`npu_ppe` gains `fin_relearn`, `fin_supported`, `fin_submit` and
`fin_unsupported`. A request requires a reason-aware backend; it skips
legacy backends rather than passing reason `0x10` to their generic
learning callback. `fin_submit` counts requests, not completed binds.

## Independent validation

On 2026-12-03 the PPE and mt7915 NPU objects compiled separately with the
existing 6.18.60 cross-toolchain commands. Both patches applied with
`--fuzz=0` and reproduced the compiled source byte for byte. Strict
checkpatch passed, excluding the signature requirement as required by
the project's authorship rules. No image or kernel was built.

Run the actual packet parser and callback tests on a Linux host or VM:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_fin_backend_test.py
CC='cc -fsanitize=undefined -fno-sanitize-recover=all' \
  python3 target/linux/airoha/hg5585f-ct/tests/npu_fin_backend_test.py
```

The test compiles the actual C functions extracted from the patch, using
Linux UAPI packet structures and a bounded skb shim. Seven tests cover
4045 parser evaluations, contiguous and split headers, all 256 TCP flag
combinations, hardware states, UDP rejection, both IP families, options,
padding, every truncation point, tuple changes and malformed headers.
The callback also covers all 32 reasons, both SoC identities and four
ingress GEM values. Both normal and UBSan runs passed.

## Deployment and remaining runtime work

These source patches are not installed on NAND. NAND retains
mt7915 release 5 and the original 6.18.60 kernel. Its backend has no
reason-aware callback, so a caller-only replacement would report
`fin_supported=0` and skip recovery. Source package release 6 distinguishes
the opt-in caller from installed release 5.

The normal `package/kernel/mt76/compile` target also completed for release
6, applying patch 140 and compiling/linking the mt76 modules without a
kernel or image build. The stripped candidate mt7915 module SHA256 is
`116259294431e13c086f9bd9d5decd1db2f874799271b38e02b02d38f1211695`.
The module, APK and build log are in workspace evidence
`build/npu-stall-20261202.Q3ylhm/fin-guarded-source/`. It is not installed
on NAND. The kernel build tree retains its original PPE source/object;
the mt76 build tree now matches the release 6 package source.

The RAM runtime tests below exercise both backend and caller without
withdrawing conntrack. Natural long-lived FIN, real RST/half-close races,
slot reuse and missing software-flow cases remain further acceptance
work. The existing `npu_fin_recover.py` remains available for an exact
individual conntrack withdrawal on the installed kernel.

This correction targets active TCP FIN entries. P7 queue recovery and
the default-disabled TDMA mutex experiment have their own runtime
evidence in [npu_rx_stall.md](npu_rx_stall.md). Pure wireless testing is
paused; further FIN and SQM work can use one Wi-Fi client and a wired peer.

## RAM runtime validation, 2026-12-03

The existing kernel build Image matched the decompressed pinned recovery
kernel. Relinking its unmodified objects reproduced that Image byte for
byte. `relink_ppe_kernel.py` then replaced only the PPE object containing
998-03/04 and a test-only fault injector. The original 41,280,512-byte
embedded initramfs remained byte-identical. The build tree was restored
after each relink. `prepare_npu_ram.py` attached installed NPU `1647724e...`
and mt7915 r6, disabled NAND, and updated FIT hashes. This uses no whole
firmware build or flash write. Preparation rejected altered baseline,
candidate hash, initramfs bounds and initramfs size in five negative checks.

First RAM boot `cbd564f7-30f0-4cda-866f-9746055aa833` recovered one
IPv4 NAT upload direction nine times in 0.378–0.521 seconds and an IPv6
bridge upload direction nine times in 0.223–0.396 seconds. Original
conntrack tuples and TCP data ports persisted. These are observed BND
transitions, with more precise backend attribution added in the next boot.

Second RAM boot `d476cdea-0dcb-4ac3-8385-806e9511c330` counted successful
commits at the guarded backend. Its test-only `test_fin` interface requires
a bound TCP entry, exact ports and the matching installed L4 software
flow while holding the driver's lock. It sets FIN in hardware and the
cached template, reproducing the diagnosed statistics-poll state.

| Data direction | Repeated recoveries | Observed BND time | Successful guarded commits |
| --- | ---: | ---: | ---: |
| Mac Wi-Fi IPv6 to LAN1 wired | 5 | 0.211–0.338 s | 0 → 5 |
| Mac Wi-Fi IPv4 NAT to WAN wired | 5 | 0.214–0.376 s | 5 → 10 |

The caller's default-off controls returned to BND through normal hardware
aging/learning after 1.39 seconds for IPv4 and 2.23 seconds for IPv6 in
this run. Thus the injected condition also has a normal recovery path;
the new backend's own commit counter identifies the enabled recovery.
Original conntrack/software-flow tuples and data ports remain present in
the before/after evidence; no conntrack delete or station reset was used
during these injections.

During wired-to-Wi-Fi IPv6 data, injecting FIN in the Wi-Fi ACK direction
left the guarded commit count at 5 through all 16 observations, despite
reason-aware submissions. FIN appeared in the initial samples and BND
returned through normal learning; the payload-only callback did not bind
ACK-only traffic. After each completed transfer, its conntrack and PPE
entries disappeared normally; the final count remained 10.

The second boot completed these single-client P4 transfers, each with
three omitted seconds. Every scheduled snapshot contained eight BND,
zero FIN/UNB, and every stream reported zero data outage:

| Path | Seconds | Receive Mbit/s | Router CPU |
| --- | ---: | ---: | ---: |
| Wi-Fi to LAN1 wired, IPv6, including payload fault injection | 180 | 1538.54 | 1.52% |
| LAN1 wired to Wi-Fi, IPv6, including ACK-only fault injection | 240 | 1381.95 | 3.43% |
| Wi-Fi to WAN wired, IPv4 NAT, including payload fault injection | 120 | 141.62 | 3.66% |
| LAN1 wired to Wi-Fi, IPv6, authorization cycle at 20 s | 60 | 1287.91 | 3.07% |

The IPv4 upload overlapped the IPv6 reverse run and serves as a functional
recovery test, not an isolated performance measurement. P7 ended at IQ 2
for every completed run. No phone or second wireless client was used.
Evidence is under workspace `build/npu-stall-20261202.Q3ylhm/`, with
`fin-count-*`, `fin-backend-*`, `fin-kernel-fault*` prefixes.

One earlier 600-second IPv4 run with the caller restored to default-off
recorded a separate stream stopping for 350 seconds; other streams kept
aggregate throughput moving. The injected stream also had a 19-second
maximum zero-data interval later in that run. P7 remained IQ 2. The runner
now reports per-stream outages so this case remains visible. That run's
aggregate zero-outage value is insufficient as a stream-health criterion;
its raw intervals and `fin-backend-v4-up2/` evidence are retained.

For subsequent long runs, add `--stall-seconds 3` to `npu_offload_run.py`.
This requires iperf3's `--json-stream` support and keeps each interval in
`iperf-stream.jsonl` while the transfer is running. A stream that sends
zero bytes for the threshold triggers immediate TCP socket, conntrack,
PPE, receive-reason and P7 captures in `stall-NNN.*`. Another capture is
armed after that stream transfers data again. Omitted intervals do not
trigger alerts. Completed streaming output is also assembled into the
usual `iperf.json`; interrupted runs keep their raw interval evidence.

## Natural long connection follow-up

RAM boot `03587dfc-180e-41ea-9c8b-017362392a5e` used the same counted
backend and mt7915 r6, with `npu_fin_relearn=Y`. A 600-second IPv6 P4
Wi-Fi-to-LAN1 transfer plus three omitted seconds measured 1538.56 Mbit/s
and 1.00% router CPU. All 22 snapshots had eight BND entries and zero
FIN/UNB, all four streams had zero zero-data intervals, and no live stall
capture fired. P7 ended at IQ 2. Backend commits and FIN submissions both
remained zero: this run exercised uninterrupted normal forwarding.
Evidence is `fin-natural-v6-stream600/` in the workspace evidence directory.

An earlier attempt in `fin-natural-v6-up900/` lost its host command sessions
during conversation continuation after connection observation 101 and
scheduled snapshot 21. It has no final iperf event and is explicitly marked
interrupted; it is excluded from completed throughput measurements.

## IPv4 connection stall follow-up

RAM boot `baf53401-42e6-48c4-a485-631c1c3c553e` repeated the natural IPv4
NAT upload with the counted backend and `npu_fin_relearn=Y`. All tests
used the Mac's physical interfaces: Wi-Fi `en0` at `192.168.5.100`, LAN1
`en6` at `192.168.5.120`, and the WAN peer socket on `en4` at
`192.168.6.231`. These are separate physical paths on the same Mac.
No phone traffic or Wi-Fi-to-Wi-Fi test was started.

| P4 data path | Measured seconds | Receive Mbit/s | CPU | Longest per-stream outage |
| --- | ---: | ---: | ---: | ---: |
| Wi-Fi to WAN, IPv4 NAT, no rate cap | 600 | 240.48 | 3.06% | 34.00 s |
| LAN1 to WAN, IPv4 NAT, no rate cap | 180 | 781.23 | 0.51% | 0 s |
| Wi-Fi to LAN1, IPv4 bridge | 120 | 1583.92 | 1.25% | 0 s |
| Wi-Fi to WAN, IPv4 NAT, corrected QDMA 100000 kbit/s | 240 | 94.11 | 4.57% | 224.00 s |

The 600-second NAT run produced four live captures. Three data connections
paused for 19.0, 24.0 and 34.0 seconds; one of them paused twice. Their
iperf sender `snd_cwnd` reached zero, while the corresponding entries
remained BND and P7 stayed at IQ 2. All 22 scheduled snapshots contained
eight BND entries, zero FIN and zero UNB for the tested data connections.
The backend guarded-commit and mt76 FIN-submit counters remained zero.
Each affected connection resumed without a driver reset or conntrack
delete. The run recorded 198843 retransmissions across its measured
intervals. Raw evidence is `fin-natural-v4-stream600-retry/`.

The wired NAT control recorded 421952 retransmissions over 180 seconds,
but retained nonzero sender congestion windows and eight BND entries with
no outage. The IPv4 bridge control recorded only 288 retransmissions and
retained eight BND entries with no outage. Their raw directories are
`fin-natural-wired-v4-control/` and `fin-natural-wifi-v4-bridge/`.

The QDMA comparison used an offloaded HTB class for WAN channel 3 and the
release 2 bucket correction. It changed no SQM classifier policy. One
connection's sender window reached zero near measured second 16 and the
stream stayed idle until the transfer ended. Its PPE pair eventually
aged out, reducing scheduled BND counts from eight to six. FIN counts
remained zero and P7 stayed at IQ 2. Aggregate throughput continued near
the configured rate through the other three streams. The offloaded HTB
class was removed after the run. This connection stall remains open;
the payload-FIN recovery and aggregate rate limit address separate
conditions. Evidence is `fin-natural-v4-qdma100/` and the matching
`*-before.txt`, `*-after.txt` and `*-counters.txt` captures.

The runner now retains each stream's retransmission total, minimum sender
congestion window and time spent with a zero window in `stream_tcp_metrics`.
Unavailable TCP metrics remain null. A live alert includes the last data
interval and the stalled interval, preserving the window transition next
to its TCP/PPE evidence. Seven runner tests pass. Next diagnosis should
capture actual sender data and receiver ACK sequence/window fields during
the pause, and compare exact-flow withdrawal while that socket is still
open. Mac packet capture currently requires a privileged BPF open; the
attempted unprivileged capture returned permission denied.
