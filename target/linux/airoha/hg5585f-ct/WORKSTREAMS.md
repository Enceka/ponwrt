# HG5585F CT development branches

Updated 2026-11-29: active work covers Wi-Fi forwarding and custom instruction
research. PON reconstruction is parked on `pon/rebuild`.

| Repository | PON branch snapshot | Wi-Fi branch base |
| --- | --- | --- |
| `build/ponwrt` | `pon/rebuild` at `c7ffe05` | `wifi/custom-instructions` from `578cd38` |
| `an7581-npu-firmware` | `pon/rebuild` at `f121da5` | `wifi/custom-instructions` from `96dc457` |
| `build/pon-drivers` | `pon/rebuild` at `14e90e8` | `wifi/custom-instructions` from `7639f2f` |

The Wi-Fi host base retains the native WLAN pair path, LAN1 ingress and egress,
CPU fallback, station reconnect handling, and IFC CPU guards. Its mt76 and
mac80211 contents match the PON branch snapshot. The Wi-Fi branch also carries
the routed WLAN station epoch fix, reset provider error propagation, and
flowtable callback teardown ordering as separate changes.

The firmware base includes the accepted idle-poll wireless path and subsequent
LAN tunnel completion and ordered fragment improvements. Wi-Fi builds use
`CT_FE_PON_GENERIC=0 CT_FE_PON_AUTH=0`. Existing board software PON interfaces
are retained for compatibility with the host base. The newer PON classifier,
NPU authorization, exclusive session, and full-image experiments remain on
`pon/rebuild`.

## Working and publishing

Switch all three main checkouts together:

```sh
git -C build/ponwrt switch wifi/custom-instructions
git -C an7581-npu-firmware switch wifi/custom-instructions
git -C build/pon-drivers switch wifi/custom-instructions
```

Use `pon/rebuild` in those commands when PON work resumes. Develop in these
main repositories and commit one feature at a time. Carry shared fixes between
branches with reviewed cherry-picks; inspect patch authorship and dependencies
before integration. Existing `master`/`main` branches retain their published
history.

Publish `pon/rebuild` and `wifi/custom-instructions` to the configured `origin`
of all three repositories. The controller feed uses
`https://github.com/Enceka/an7581-pon-drivers.git`.
Private RAM images, calibration, connection records, and test output stay in
workspace `build/`. PON test artifacts formerly under the host checkout are
preserved in `build/pon-branch-artifacts-20261129/`.

## Verification and next work

- Host: native pair/CPU guard regressions, routed station epoch reuse, reset
  provider faults, and hardware flowtable callback teardown.
- Firmware: stock protocol tests and `.insn` encoding validation; retain the
  existing WLAN ABI and DMA ownership contract.
- Custom instructions: review measured ISA evidence and build a bounded RAM
  probe with trap recovery and cycle measurements. AES follows verified
  instruction or engine capability, standard vectors, and a software fallback.

Branch switching changes the development source checkouts. Running board
firmware is tracked by its boot identity and RAM FIT manifest separately.
