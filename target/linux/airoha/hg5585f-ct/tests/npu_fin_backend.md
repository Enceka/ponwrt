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

These source patches are not installed on the router. NAND retains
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

Automatic BND recovery still needs a runtime test with both the backend
and caller, an active data flow that enters FIN, and evidence that the
original conntrack and TCP transfer survive the transition. Include real
FIN/RST teardown, slot reuse and missing software-flow cases. The
existing `npu_fin_recover.py` remains available for an exact individual
conntrack withdrawal on the installed kernel.

This correction targets active TCP FIN entries. P7 queue recovery and
the default-disabled TDMA mutex experiment have their own runtime
evidence in [npu_rx_stall.md](npu_rx_stall.md). Pure wireless testing is
paused; further FIN and SQM work can use one Wi-Fi client and a wired peer.
