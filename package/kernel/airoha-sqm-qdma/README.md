# HG5585F QDMA egress bucket unit correction

The QDMA channel egress bucket exponent represents **1024 bytes times
2^exponent**. The existing Ethernet driver encodes `__fls(bucket_bytes)`
directly. An HTB quantum of 128 KiB consequently selects exponent 17 and
allows 128 MiB of idle credit. A 100 Mbit/s upload can exceed its limit
for several seconds before settling near 94 Mbit/s TCP payload throughput.

The earlier one-shot token reset experiment in release 1 isolated the
stored credit but left the oversized bucket in place. Credit grew again
while idle. Release 2 corrects the bucket exponent itself, replacing the
experimental `prime_channel` parameter with `correct_channel`.

## Runtime correction without an image rebuild

```sh
make package/kernel/airoha-sqm-qdma/compile \
  CONFIG_PACKAGE_kmod-airoha-sqm-qdma=m V=s
# Install the matching kmod-airoha-sqm-qdma package, then:
modprobe airoha_sqm_qdma
# After tc configures an offloaded HTB class for WAN lan3:
echo 3 > /sys/module/airoha_sqm_qdma/parameters/correct_channel
cat /sys/module/airoha_sqm_qdma/parameters/corrected
```

The main SQM control tool invokes this operation after creating or changing
an HG5585F QDMA0 HTB class. It loads the module on demand and removes the
class if correction fails. No polling or periodic balance reset is used.
Loading the module alone changes nothing; there is no autoload entry.

The operation accepts channels 0–3 and requires enabled byte-mode meters.
For each committed/peak meter it converts the legacy exponent 12–17 to
2–7, preserving the requested 4–128 KiB bucket. Already corrected exponents
2–7 are accepted unchanged. Other exponents and packet mode are rejected.
`corrected` counts changed exponents. Any positive balance above the new
bucket's fixed-point capacity is cleared; signed token debt is retained.

The module checks the HG5585F CT board compatible, the bound EN7581
Ethernet platform device and its named QDMA0 resource at `0x1fb54000`, size
`0x2000`. It maps only this resource for the operation, uses the driver's
trTCM indirect command/data registers with a completion timeout, and
verifies the new exponent by reading it back. RTNL serializes against tc
configuration and the platform device lock covers the temporary mapping.

It retains no register mapping and changes no rate, scheduler, meter
enable bit or global mode. The corrected bucket remains programmed after
unloading; deleting the HTB class disables the meter normally. A subsequent
tc class change on the existing kernel needs correction again. SQM performs
that correction for both apply and autorate rate changes.

Patch `998-02-net-airoha-encode-egress-byte-buckets-in-kibibytes.patch`
also fixes the driver calculation for a future kernel build. It was
checked against the existing kernel source without building a kernel.
The runtime module accepts that calculation's exponents unchanged for
SQM's 4–128 KiB range.

## Unit provenance

The reference is the original AArch64 `qdma_lan.ko` from the stock 6.6
rootfs, SHA256
`d0b13f68803c4c7ffdd6f1723ba01f98d5ae8de5b8cd0c512d78e7cf70d35e35`.
Its symbols and relocations identify these functions:

| Function | Address | Relevant behavior |
| --- | --- | --- |
| `qdma_dev_trtcm_cfg_init` | `0x1ec4c` | Type 3 config base is QDMA + `0x1010`; byte unit is 1024 |
| `generalSetTrtcmBucketSize` | `0x1c4e0` | Selects the byte unit and searches exponents 0–17 |
| `generalGetTrtcmBucketSize` | `0x1c5f4` | Returns `trtcmBucketByteUnit[type] << exponent` |

The initialized `trtcmBucketByteUnit` array is at `.bss+0x1188`; the
64-bit store at `0x1eca0` writes `0x0000010000000400` to its type 3/4
entries. The low word is type 3's 1024-byte unit. No vendor binary is
included in the repository. Disassembly evidence is saved in workspace
`build/npu-stall-20261202.Q3ylhm/vendor-qdma-lan-disassembly.txt`.

## Board validation, 2026-12-03

Only this module and SQM userspace were compiled. Kernel 6.18.60, patched
mt7915 release 5 and NPU SHA256 `1647724e...` remained unchanged on NAND
boot `edeb804c-0f3a-40f3-a7d3-e83b459e50ed`.

The first corrected 100 Mbit/s upload followed **30 seconds of idle** and
measured 93.87 Mbit/s over 25 measured seconds, with eight data PPE BND
entries in all five snapshots. The committed and peak bucket exponents
both read 7; both idle balances read `0x00800000`, exactly
`128 KiB << 6`, and P7 ended at IQ 2. This replaces the failed release 1
idle result of 114.37 Mbit/s over 25 seconds after only eight seconds idle.

The integrated `sqm-npu` release 4 then configured each rate through its
normal apply path, without a manual correction request. The first apply
started with the correction module unloaded and verified on-demand loading.
Each transfer followed 30 seconds idle, ran four TCP streams for 20 measured
seconds after three omitted seconds, and retained eight data BND entries
in every snapshot:

| Limit kbit/s | Wi-Fi to WAN Mbit/s | CPU | WAN to Wi-Fi Mbit/s | CPU |
| --- | ---: | ---: | ---: | ---: |
| 40000 | 37.65 | 5.19% | 37.50 | 5.17% |
| 100000 | 94.05 | 5.81% | 93.65 | 6.48% |
| 200000 | 183.89 | 4.29% | 184.61 | 6.53% |

All raw omitted intervals were also checked. The first three upload
intervals at 100 Mbit/s were 96.72/94.59/94.21 Mbit/s. A separate
25-second upload with **zero omitted seconds**, again after 30 seconds
idle, measured 92.42 Mbit/s and eight BND entries throughout.

The minimum 64 kbit/s configuration selected exponent 2 for both meters.
Two repeated correction requests left `corrected` unchanged at 14.
Inputs `-1`, `4`, `99`, `garbage`, disabled channel 0 and channel 3 after
SQM stop were rejected. At the end both SQM modules were unloaded,
the original `wan.enabled=0` configuration restored and global egress
configuration verified as `0xc0280019`.

Raw JSON, register captures and PPE snapshots use `sqm-unit-*` prefixes in
the evidence directory. The original disabled SQM configuration is restored
after tests. The separate switch CPU meter supplies aggregate WAN download
limiting; its topology and scope are documented in
[the switch module README](../airoha-sqm-switch/README.md).
