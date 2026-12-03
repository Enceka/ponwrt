# AN7581 native per-flow meter integration

The PPE driver now translates indexed SQM byte policers to shared QDMA
ingress meters selected by `ts_id`. RAM validation covers IPv4 WAN upload,
WED download, LAN1/QDMA1 download, IPv6 bridge traffic, live rate changes,
station reconnect and SQM stop. The installed NAND kernel still uses its
previous driver. The aggregate WAN channel shaper and switch CPU-port
meter are implemented separately.

## Primary source

Reference SDK: `lotusmomo/airoha_sdk`, commit
`32b5aa356c2406edef8806aaf75451ff0a5286f2`. Relevant original files:

| File / function | Interface established by the source |
| --- | --- |
| [`private/hw_nat/foe_fdb_7581_64Byte.h`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/foe_fdb_7581_64Byte.h) | Native `ts_id` is bits 23:16 of the flow's queue data word; extra meter groups have separate fields |
| [`private/hw_nat/ra_nat_entry.c`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/ra_nat_entry.c), `ppeUpdateAcntInfo` | With account/meter v2, writes meter0 to `ts_id`, meter1 to group2 and meter2 to group3 for IPv4, IPv6 and L2 entries |
| [`private/fe/fe_account_meter_init.c`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/fe/fe_account_meter_init.c), `fe_account_meter_init_by_chip` | EN7581 uses meter0 for device MAC, meter1 for traffic QoS and meter2 for WAN policy |
| [`private/fe/fe_account_meter_api.c`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/fe/fe_account_meter_api.c), `set_qdma_meter_ratelimit` | All three groups use `INGRESS_TRTCM`; selector is `(meter_type << 8) \| meter_id`; selects rate-limit or dual-bucket API from the active global mode |
| [`private/qdma/qdma_lan/qdma_dev.c`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/qdma/qdma_lan/qdma_dev.c) | Separate rate-limit and dual-bucket command encodings, token-rate and bucket accessors |
| [`private/qdma/qdma_lan/qdma_dev_7581.h`](https://github.com/lotusmomo/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/qdma/qdma_lan/qdma_dev_7581.h) | Chip-specific ingress bucket byte unit is 1024; meter group limits are 127, 31 and 15 |

SDK copies and its complete tree manifest are saved under workspace
`build/npu-stall-20261202.Q3ylhm/sdk-source/` and `vendor-sdk-tree.json`.
The SDK code is not copied into this package. The stock `qdma_lan.ko`
disassembly used for the earlier channel bucket correction remains useful,
but its generic initializer and this EN7581-specific initializer assign
different ingress bucket units. Use the EN7581 path for the new backend.

## Register and selector distinctions

The current driver already defines `AIROHA_FOE_SHAPER_ID` as bits 23:16
and initializes it to `0x7f`. The SDK QDMA TX message declares meter0 as
a seven-bit field with `0x7f` meaning no meter. Group0 IDs below the RX-ring
count are reserved by `fe_api_set_meter_ratelimit`; allocation must preserve
those IDs and the no-meter sentinel. The backend also needs a shared
allocation/refcount keyed by the SQM action `hw_index`, so different flows
belonging to one host/application consume the same bucket.

QDMA ingress configuration is at block offset `0x0070`. Its single-bucket
commands put the index in bits 23:16. Dual-bucket commands use bits 23:17
for the index and bit 16 for committed/peak selection. Both use group bits
27:26 and parameter type bits 29:28. Use the API matching the current mode
and keep the global mode unchanged: RX-ring policers share this engine.

RAM boot `baf53401-42e6-48c4-a485-631c1c3c553e` read QDMA0 ingress
configuration `0x8008007d`: enabled, single-bucket mode, fast tick 125,
slow ratio 8. Egress read `0xc0280019`; SLA read `0x40280019`. These are
observed runtime values, not a configuration to write wholesale.

The legacy `ppeHookSetMeterGroup` address `0x1fb5200c` returned
`0xdeadbeef` in the same RAM session. No meter value was written there.
The SDK's EN7581 account/meter-v2 API provides the QDMA route above.
Its older `ecnt_ppe_meter_add` special case is explicitly `isEN7580`;
it should not be used to select the EN7581 implementation.

## Integration and acceptance

`997-04` emits SQM `FLOW_ACTION_POLICE` with an indexed shared action,
drop on exceed and pipe on conform. `998-05` serializes its indirect meter
access with existing RX-ring meter programming. `998-06` validates the
action and allocates group0 IDs 32..126, keyed by QDMA bank and action
index. It saves and restores all four parameters, preserves global mode
and ticks, and quarantines failed rollback or SRAM invalidation resources.
The allocator accepts one byte policer, requires an IPv4 HNAPT or IPv6
five-tuple entry and rejects unsupported action semantics.

`998-07` implements replacement of installed L4 actions. It validates and
allocates the candidate before replacing the cookie index, invalidates the
old hardware entry and swaps learning templates under `ppe_lock`, then
releases the old meter. Previously an existing cookie returned `EEXIST`,
so policy changes kept the original hardware actions. Native L2 rule
replacement remains outside this implementation.

PPE queue IDs for WED currently remain zero. Meter selection and WED queue
scheduling should be tested independently. Hardware rate policing still
needs a separate latency/AQM design; the measured aggregate limits and
autorate behavior are documented in [README.md](README.md).

## Exact-flow RAM experiment, 2026-12-03

`tests/ppe_native_meter.h` is an optional extension of the existing RAM FIN
test harness. Compile the PPE object with both `AIROHA_PPE_FIN_TEST` and
`AIROHA_PPE_METER_TEST`; normal builds omit the extension. The HG5585F CT
and disabled-NAND guards also apply to writes to `ppe/test_meter`.
The experiment uses only group0 ID 126. IDs 0..31 belong to this driver's
RX rings, and ID 127 is the no-meter sentinel.

The helper saves all four parameters of a disabled meter before enabling
it, preserves global mode/ticks, uses 64-bit token arithmetic, and reads
back each programmed value. Byte-mode token encoding is
`rate_kbit * fast_tick_us * 64 / 8000`; the bucket exponent rounds up in
1024-byte units. At a 125-us tick, 100000 kbit/s read back as token value
`0x186a0`; the 128-KiB bucket exponent read back as 7.

Flow attachment requires an exact slot and original IPv4 TCP addresses
and ports, BND state, no existing meter, and a matching installed L4
software flow under `ppe_lock`. Both hardware and the software template
receive the selector. The helper records up to eight flow cookies before
committing, so a failed SRAM commit remains eligible for rollback.
Restoration looks up the installed flow again and checks its tuple/type
before resetting the selector. It also clears a surviving software
template after hardware expiry. A global mode/tick change blocks further
programming until the test is reconciled.

First RAM boot `b43ebb42-0160-4ca8-a12e-a12f063e33ab` used the guarded FIN
backend, mt7915 r6 and NPU SHA256 prefix `1647724e5886`. Each transfer ran 75 seconds
(80 for shared upload), with an initial baseline, 100M and 200M stages,
then live removal. Rate changes kept the same TCP sockets open.
The table uses whole measured intervals, omits the first three seconds
after each change, and reports application throughput in Mbit/s.

| Data path / selected flows | Baseline | 100M meter | 200M meter | Removed |
| --- | ---: | ---: | ---: | ---: |
| Wi-Fi to WAN, one TCP connection, QDMA0 | 197.00 | 92.61 | 167.33 | 197.54 |
| Wi-Fi to WAN, two connections sharing QDMA0 meter | 150.36 | 91.13 | 146.73 | 155.86 |
| WAN to Wi-Fi/WED, two connections sharing QDMA0 meter | 941.52 | 93.87 | 177.32 | 940.32 |
| Wi-Fi to LAN1, QDMA0 negative control | 687.48 | 950.13 | 1123.09 | 901.34 |
| Wi-Fi to LAN1, two connections sharing QDMA1 meter | 1542.49 | 93.32 | 171.46 | 1235.93 |

Shared upload also ran a separate unmetered TCP connection. It continued
at 116.21 Mbit/s during the selected flows' shared 100M stage, while their
combined rate was 91.13 Mbit/s. The extra connection also competed for the
uncapped and 200M stages; the 100M stage establishes the shared cap.

The negative control used the QDMA0 bucket on traffic destined for LAN1.
The LAN1 GDM device selects QDMA1 in this driver, whereas DSA WAN egress
and WED used the tested QDMA0 bucket. Its selector changed to 126, but
QDMA0 tokens remained full and traffic continued above the configured
rates. Production allocation must include the QDMA bank in its key.

The final row ran in second RAM boot
`a68dccbb-2843-4032-9e80-44cc7939d857`, using the final bank-selectable
helper. Switching that same LAN1 path to QDMA1 produced the 100M and 200M
caps. While two flows were attached, attempts to change banks, program a
zero rate and attach an out-of-range slot all returned errors; the helper
retained bank 1, two flows and the unchanged global configuration.
The final source compiled with `-Werror`; its PPE `.text` was identical
to the RAM-tested v2 object after the last brace-only formatting change.

The first four transfers had no zero-data intervals. The QDMA1 run
recorded 0.990 seconds without aggregate data and a longest individual
connection pause of 1.993 seconds; it generated no 8-second stall alert.
All five data directions stayed BND in scheduled snapshots, P7 remained IQ 2/OQ 0, and
all four meter parameters returned to their saved zero values. The meter
was removed while traffic was active. Per-second SSH/PPE snapshots add
CPU load; use lower-frequency observation for later CPU acceptance.
Both endpoints were physical interfaces of the same Mac. Pure
Wi-Fi-to-Wi-Fi testing remained paused.

Workspace evidence is under `build/npu-stall-20261202.Q3ylhm/`:
`native-meter-runtime-summary.json`, the five `native-meter-*-control/`
directories, corresponding traffic directories, and
`native-meter-register-probe.txt` and `native-meter-v4-lan1-bank1-negative.json`.
The initial bridge attempt using a
split `printf` write stopped before flow attachment and is excluded.

### Repeating a selected flow test

Prepare a RAM-only kernel using the existing FIN fault patch and the two
test macros above. Relink only that PPE object with
`relink_ppe_kernel.py`, preserving the pinned initramfs, then use
`prepare_npu_ram.py` and the restoring `npu_ram_boot.py` lifecycle.
After starting an IPv4 TCP upload on one Wi-Fi client:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_native_meter_run.py \
  --ssh /tmp/hg5585f-ssh \
  --source 192.168.5.100 --destination 192.168.6.231 \
  --destination-port 5393 --flows 1 --bank 0 --seconds 15 OUTPUT
```

`--source-port` selects a reverse/download direction; `--flows 2` attaches
two matching bound connections to the same bucket. `--bank 1` selects the
other QDMA only while no meter is owned. The runner checks for existing
126 references across bound/FIN IPv4, IPv6 and L2 entries, records every
snapshot and change time, and restores on an error while the original
boot is still running. Always restore NAND through the RAM lifecycle.

Seven runner tests cover shared attachment, restoration after a partially
failed write, changed-boot handling, an existing IPv6 selector, wrong
flow count and selecting/resetting the QDMA bank:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_native_meter_run_test.py
```

Both RAM lifecycles restored the installed NAND system. Final verification
at 12:25 CST used boot `72243261-4f9b-463f-8fca-ad074c76f2be`: both radios
were restored, the Mac was authorized on 5 GHz, P7 was IQ 2/OQ 0,
`sqm-npu.wan.enabled=0`, and the SQM helper modules were absent. Installed
mt7915 remained r5, SHA256 prefix `ddd8974ed978`, and NPU remained
`1647724e5886`. Evidence: `native-meter-nand-restored.txt`.

## Production action RAM validation, 2026-12-03

Only `airoha_eth.o` and `airoha_ppe.o` were replaced in a relink of the
pinned recovery kernel. Baseline relinking reproduced the original Image
byte for byte; the complete 41,280,512-byte initramfs was retained, and the
VM's original objects and build outputs were restored. The RAM device tree
disabled NAND. NPU SHA256 remained `1647724e5886`; mt7915 r6 was used in RAM.
No whole firmware build or NAND installation was performed.

The first candidate established real `sqm-npu-ctl host-limit` allocation
and shared 100M upload/download. Its live 200M update remained at 94M,
and readding a deleted cap left existing sockets uncapped. This exposed
the driver's existing-cookie `EEXIST` path. These failed update results
are retained as `native-police-v4-down*` evidence.

The corrected candidate includes `998-07`, Image SHA256
`f618e4beccb0bc043f65196152d64465dd37ee190bf3f0ed10e958a82d83b795`,
FIT SHA256 `7c1eed0d4ed159b9bc7937fdeac01cdceeff0f97370f8a57cd761de64750ff0f`.
The following measurements used real SQM policy commands. Each selected
pair of TCP connections shared one meter per direction; the table gives
application throughput in Mbit/s.

| Path | Setting / event | Result |
| --- | --- | ---: |
| WAN to Wi-Fi, IPv4 P2, same sockets | 100M | 94.05 |
| Same transfer | update to 200M | 188.26 |
| Same transfer | remove host cap | 937.22 |
| Same transfer | readd 100M | 93.61 |
| WAN to LAN1, IPv4 P2 | 100M, QDMA1 egress | 94.10 |
| Wi-Fi to LAN1, link-local IPv6 P2 | 100M, QDMA1 egress | 92.84 |
| LAN1 to Wi-Fi, link-local IPv6 P2 | after station reconnect, 100M | 91.46 |
| Same IPv6 transfer | SQM stopped during traffic | 1371.33 |

The 100-second IPv4 update run retained four data BND entries at all five
scheduled snapshots, with no zero-data intervals. Settled snapshots show
the new action generations and meter IDs, then selector 127 after removal,
and a new 100M generation after readdition. The 90-second IPv6 download
deauthenticated the Mac at 15 seconds and stopped SQM at 50 seconds. All
five scheduled snapshots retained four BND entries; its per-second output
contained no zero-data intervals. The meter list was empty after stop.
All completed physical-path tests ended with P7 IQ 2/OQ 0.

The separate 65-second IPv4 upload update run retained four BND entries
throughout. One connection paused for 4.00 seconds while its peer continued;
the aggregate transfer had no zero interval or eight-second stall alert.
This remains part of the previously observed IPv4 TCP/NAT congestion issue.
An initial global-ULA IPv6 attempt stayed on the Mac's local path and is
excluded; the accepted IPv6 runs used interface-scoped link-local peers
and had actual router PPE entries.

The seven native allocator tests compile the production header and cover
sharing, both banks, IPv6 field selection, conflicting profiles, all five
programming steps with partial-write rollback, failed restoration,
invalidation quarantine, exhaustion/reuse, foreign enabled IDs, read and
allocation failures, and encoding bounds. They pass with UBSan. All 38
tests in the directory pass in the Linux VM, including 4,045 FIN packet
parser evaluations. Both driver objects compile with `-Werror`; the three
patches and overlay header pass strict checkpatch, with missing signoff
checks omitted according to the project's authorship policy.

Workspace evidence is under `build/npu-stall-20261202.Q3ylhm/`:
`native-police-v2-*`, `native-police-production-stages.json`,
`police-relinked-v2/manifest.json` and `native-police-v2-final-stop.txt`.
Pure Wi-Fi-to-Wi-Fi testing remains paused. Remaining acceptance includes
per-application classification policies, prolonged fault observation and
latency/AQM behavior. No new image defaults enable these experiments.

Both production RAM lifecycles exited through the checked NAND restore
path. At 13:34 CST, boot `91e58447-f3e6-4ece-ad32-f42f7c9e676d` had both
APs restored, the Mac authorized on 5 GHz, SQM disabled, helper modules
absent, mt7915 r5 (`ddd8974ed978`) and NPU `1647724e5886`. P7 read IQ 2/OQ 0
and TDMA1 context/consumer both read `0x50`. The final record is
`native-police-nand-restored.txt`.

## 2026-12-03 phases 1–3: application policies, congestion and latency

All results below used RAM kernels and temporary runtime policies; the new
kernel changes were not flashed to NAND. Pure Wi-Fi-to-Wi-Fi testing remains
paused. Rates are measured TCP throughput in Mbit/s, not configured line rates.

Phase 1 classified TCP/5431 as `app:5001`, sharing the application bucket
across two connections. The same downstream sockets measured
94.21 / 188.23 / 923.33 / 94.09 Mbit/s for 100M / 200M / removed / restored
100M policies. Unclassified TCP/5439 concurrently reached 840.32 Mbit/s,
confirming selector isolation. Upstream four-stage results were
94.15 / 188.39 / 227.25 / 94.05 Mbit/s; the uncapped upstream result is
specific to that run. Stop removed application rules and released meters.

The 4K SRAM congestion fix (`998-08`) uses the SDK SRAM fast-path profile
scaled for 4096 descriptors, replacing inherited channel/queue minima 22/2
while retaining the 16K profile. RAM LAN1-to-WAN controls reduced
retransmissions by 82%; a 60-second no-SQM Wi-Fi-to-WAN run had no stalls.
The final relink combined native `998-02` with `998-08`, without a helper:
channel 3 exponent was natively 7. After 30 seconds idle, a 60-second upload
with `--omit 0` received 94.11 Mbit/s, with first-five-second sender rates
96.36 / 95.17 / 94.47 / 94.57 / 93.11 Mbit/s and 1,800 retransmissions.
It showed no initial burst or zero-throughput interval.

The 100M QDMA shaper queues packets: the 60-second P4 test had no stalls.
The 100M `app:5001` ingress policer drops excess traffic without a queue:
P2/P4 runs had 16/19-second stalls. These are distinct mechanisms and
acceptance outcomes. With 100M WRR8 upstream scheduling, placing bulk
traffic in `q4` and ICMP in `q0` reduced measured ping loss from
1.2%–2.17% to 0%, and p95 from 15.47 ms to 7.64–8.14 ms.
Downstream WED egress remains fixed to `q0`; the application 100M policy
measured p95 6.86 ms versus 15.44 ms for `switch-cpu`. These observations
cover the tested workloads, rather than a general AQM guarantee.

Evidence under `build/npu-stall-20261202.Q3ylhm/`:

- `phase1-sqm-app/`: classification, shared buckets, live replacement,
  unclassified control, stop cleanup and initial latency controls.
- `phase2-v4-nat-stall/`: individual TCP stalls and SRAM threshold controls.
- `phase3-qdma-aqm/`: queued shaper versus ingress policer, WRR isolation.
- `phase3-fix-sram4k/`: final 4K fix, native idle-start relink, no-SQM
  controls and downstream latency comparisons (`results.json`/`results.txt`).

The final recorded NAND restoration is boot
`222cb09f-7d6a-42d6-9f4e-41b5f2aac303`, in
`phase3-fix-sram4k/nand-restored.txt`: both APs restored and SQM disabled.
