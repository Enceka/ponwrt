# AN7581 native per-flow meter integration

The next per-host/application hardware policer should use the QDMA ingress
meter selected by the PPE entry's `ts_id`. The aggregate WAN channel shaper
and switch CPU-port meter are already implemented separately. This file
records the native interface for implementing and testing the per-flow
backend; that backend is not yet enabled by `sqm-npu`.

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
