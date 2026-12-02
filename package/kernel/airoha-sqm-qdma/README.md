# HG5585F QDMA token balance experiment

An offloaded HTB class programs QDMA's token rate and bucket exponent.
On this board, activating a class after a disabled meter can leave a
positive token balance much larger than the selected bucket. The meter
then allows a multi-second burst before reaching the requested rate.
The steady rate is correct, so a test that omits the initial interval
can miss this behavior.

For a 100 Mbit/s WAN upload, the captured class had rate word `0x4e20`,
bucket exponent 17 and an initial committed balance `0x95ce7b80`, above
the maximum `131072 << 6` fixed-point token balance. Four upload streams
ran at 214–294 Mbit/s for the first two seconds in one capture; another
run exceeded the limit for longer and averaged 120.67 Mbit/s over its
20-second measured window. The PPE directions were already bound.
Clearing the committed and peak balances restored approximately
94 Mbit/s TCP payload throughput.

This optional experimental module provides a one-shot correction for the existing
kernel, without replacing the Ethernet driver or rebuilding the router
image. It has no autoload entry and changes nothing when loaded alone.
Writing a channel index 0–3 to `prime_channel` checks the two enabled
meters and resets only a positive balance above its configured bucket.
Valid balances and signed token debt are retained. `corrected` counts
the meter balances reset, and `prime_channel` reports the last successful
request (initially -1).

```sh
make package/kernel/airoha-sqm-qdma/compile \
  CONFIG_PACKAGE_kmod-airoha-sqm-qdma=m V=s
# Install the matching kmod-airoha-sqm-qdma package before using this:
modprobe airoha_sqm_qdma
# After tc configures an offloaded HTB class for WAN lan3:
echo 3 > /sys/module/airoha_sqm_qdma/parameters/prime_channel
cat /sys/module/airoha_sqm_qdma/parameters/corrected
```

The operation is restricted to HG5585F CT and the bound EN7581 Ethernet
device's named QDMA0 resource at `0x1fb54000`, size `0x2000`. It uses the
driver's trTCM indirect parameter command/data registers, checks command
completion with a timeout, validates the enabled meter and bucket
exponent 12–17, and serializes with tc configuration through RTNL. The
platform device lock covers the short-lived MMIO mapping. No switch
register scan, background polling or packet processing hook is used.
The module does not retain register mappings or change rate, burst size,
scheduler, enable bits or token debt. Unloading needs no restoration.

An experimental userspace hook primed a channel immediately after its HTB
rate was set. The idle regression below failed, so this hook was removed
and the installed `sqm-npu` release 2 restored. The committed control tool
does not load or invoke this experimental module. The existing switch CPU
meter provides aggregate WAN download limiting separately.

## Board validation, 2026-12-03

Only the module and SQM userspace package were compiled. The patched
mt7915 release 5 and unchanged NPU SHA256 `1647724e...` were running on
NAND boot `edeb804c-0f3a-40f3-a7d3-e83b459e50ed`.

| Experimental apply-time priming | Direction | TCP receive Mbit/s | Router CPU |
| --- | --- | ---: | ---: |
| 40000 kbit/s | Wi-Fi to WAN | 37.41 | 5.13% |
| 100000 kbit/s | Wi-Fi to WAN | 94.12 | 5.66% |
| 200000 kbit/s | Wi-Fi to WAN | 187.47 | 4.67% |
| 100000 kbit/s | WAN to Wi-Fi | 93.72 | 5.81% |

Each test ran four streams for 16 measured seconds after a 3-second omit
period; all snapshots had eight data BND slots and final P7 IQ 2. Raw
intervals, including omitted intervals, are saved. The manual priming
test had an initial one-second interval around 116 Mbit/s before settling
at 94 Mbit/s; this module removes the excessive stored balance, while
short packet/transport startup bursts remain observable. It does not
promise strict instantaneous rate enforcement.

Guard tests rejected `-1`, `4`, `99`, `garbage` and disabled channels
without incrementing `corrected`. During idle observation, the hardware
balance grew again after priming. Repeated requests could therefore reset
new excess credit; one capture recorded correction counts 2, 4, 4, and
another continued incrementing as command/logging time elapsed. An
eight-second idle period after apply reproduced a 114.37 Mbit/s average
over a 25-second upload configured at 100 Mbit/s. Clearing global egress
mode bit 30 in a separate bounded test also retained the burst (108.23
Mbit/s average), and that register was restored to `0xc0280019`.

The outstanding problem is ongoing credit accumulation during idle, not
only the stored balance at HTB activation. A single reset is useful for
isolating this mechanism but is incomplete as an operational fix. This
module remains a manual research tool; there is no background correction
or production integration. Both SQM modules were unloaded, the experiment
package removed from the router, and the original `wan.enabled=0`
configuration restored after validation. Evidence is under workspace
`build/npu-stall-20261202.Q3ylhm/`, prefixes `sqm-startup-upload`,
`sqm-zero-bucket`, `sqm-prime-*` and `sqm-auto-prime-*`.
