# AN7581 native per-flow meter integration

RAM tests now demonstrate a QDMA ingress meter selected by the PPE entry's
`ts_id` on both IPv4 WAN upload and WED download. Two connections can share
one aggregate bucket, and removing it restores forwarding speed on the
existing sockets. The production per-host/application backend still needs
the action parser and meter lifecycle integration. `sqm-npu` does not yet
enable this backend. The aggregate WAN channel shaper and switch CPU-port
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
drop on exceed and pipe on conform. The current PPE action parser rejects
that action. Add the policer only after its hardware selector is validated
on one exact bound flow. Required steps are:

1. Reserve an unused group0 meter, save its state and read back programming.
   Encode the byte rate with 64-bit arithmetic and the EN7581 bucket unit.
   Preserve global mode/tick settings and existing RX-ring meters.
2. Attach its ID to an exact IPv4/IPv6 flow and compare meter-off, two
   different rates, and meter removal. Test upload and WED download
   separately; current WAN uses a DSA port on QDMA0, so vendor LAN/WAN
   direction names need mapping to this board's actual path.
3. Verify that two connections sharing one action share its aggregate cap,
   and that an unrelated action remains independent. Then implement the
   production action parser, allocation, reference counting, rollback and
   deletion under the existing driver synchronization.
4. Verify continued BND forwarding, station reconnect, flow expiry/reuse,
   action update and removal, plus teardown while traffic is active.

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
