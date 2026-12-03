# HG5585F switch CPU port download meter

This optional module controls the EN7581 switch CPU port egress meter via
the switch driver's regmap. WAN packets entering a DSA user port cross
this meter before the PPE forwards them to Wi-Fi or the independent LAN1
GDM port. Wi-Fi-to-Wi-Fi forwarding stays outside this meter.

The existing QDMA HTB offload on the WAN DSA channel provides upload
shaping. Its LAN channel counterpart covers DSA LAN ports, while LAN1 and
WED wireless egress follow different paths. The CPU port meter supplies
an aggregate download limit for those paths while retaining PPE offload.

## Supported topology

- Board compatible: `fiberhome,hg5585f-ct`.
- Switch compatible: `airoha,en7581-switch`.
- Default DSA conduit: `eth0`; default WAN switch port index: `3` (`lan3`).
- All other DSA user ports must have no carrier. LAN1 uses a separate GDM
  and can stay connected. Other active switch ports would share the
  download bucket with WAN traffic.
- A limit of 64 through 1000000 kbit/s, or zero to disable.

The module checks the topology before enabling the meter. A carrier-up
event on another switch user port restores the saved meter and clears the
reported rate. Existing hardware meter ownership is respected: activation
fails with `EBUSY` when the meter is already enabled, or its programmed
value changed externally. Unloading or writing zero restores the previous
meter and byte-accounting setting. The accounting register is shared, so
the module restores its low byte only while that byte still matches the
setting it installed.

The register encoding follows the existing switch TBF implementation in
`drivers/net/dsa/mt7530.c`. Only the CPU port meter and the low byte of
the global accounting register are accessed. Do not scan the switch's
whole debugfs regmap register space: it includes invalid address holes.

## Build and load without rebuilding an image

Use the kernel build tree and configuration matching the running router:

```sh
make package/kernel/airoha-sqm-switch/compile \
  CONFIG_PACKAGE_kmod-airoha-sqm-switch=m V=s
```

Install the resulting `kmod-airoha-sqm-switch` package, or copy its `.ko`
to the router's `/tmp` for a temporary test:

```sh
insmod /tmp/airoha_sqm_switch.ko
echo 100000 > /sys/module/airoha_sqm_switch/parameters/download_kbps
cat /sys/module/airoha_sqm_switch/parameters/download_kbps
echo 0 > /sys/module/airoha_sqm_switch/parameters/download_kbps
rmmod airoha_sqm_switch
```

Load with rate zero; set the writable parameter after initialization.
`conduit` and `wan_port` are read-only module parameters. The package has
no autoload entry and is not selected in the image defaults.

## Board validation, 2026-12-03

Running kernel: 6.18.60. Only this module and `sqm-npu` userspace were
compiled for this validation. The independent WAN test host was on
`192.168.6.231`, WAN `lan3` on `192.168.6.220`; the receiving Mac used
Wi-Fi `192.168.5.100` or wired LAN1 `192.168.5.120`. Each download ran
four TCP streams for 14 seconds after a 3-second omitted interval.

| Destination | Limit kbit/s | TCP receive Mbit/s | Router CPU |
| --- | ---: | ---: | ---: |
| 5 GHz Wi-Fi | 40000 | 37.54 | 5.22% |
| 5 GHz Wi-Fi | 100000 | 93.71 | 5.78% |
| 5 GHz Wi-Fi | 200000 | 185.28 | 5.25% |
| LAN1 | 100000 | 93.77 | 0.69% |
| 5 GHz Wi-Fi, meter disabled | 0 | 941.24 | 5.46% |

The rate includes Ethernet accounting; TCP payload throughput is lower
than the configured wire rate. Data connections retained PPE binding.
Earlier isolated WAN upload tests at 40000/100000/200000 kbit/s measured
37.0/94.1/188.1 Mbit/s through the QDMA WAN shaper.

Raw JSON, flow snapshots and CPU counters are in the workspace evidence
directory `build/npu-stall-20261202.Q3ylhm/`, named
`sqm-isolated-*` and `sqm-upload-*`.

Runtime guard checks rejected rates `1`, `63`, `1000001`, `-1` and
`garbage` while retaining the previous 100000 kbit/s setting. An invalid
WAN index (`wan_port=99`) failed module initialization. Apply with
`autorate=1` failed in that earlier release, and apply/status with autorate disabled reported the
configured 200000 kbit/s rate. Both stop and unloading an active module
restored CPU port meter `0x00000000` and accounting `0x00000104`.
Details are in `sqm-guard-results.json` in the same evidence directory.

Userspace release 5 adds autorate support without changing this module.
It reads WAN receive counters, programs this meter for download changes,
and stops writing when the meter has been disabled. Loss, loaded-delay,
increase, idle-recovery and disabled-meter runtime checks are recorded in
[the SQM README](../../custom/sqm-npu/README.md).

## Scope

This is an aggregate hardware rate meter. Per-flow latency scheduling,
CAKE AQM, and per-host/application policing require further driver work.
The current PPE driver rejects `FLOW_ACTION_POLICE`; enabling those caps
does not provide a hardware meter. WED also currently forces its queue
ID to zero, so QDMA queue weights do not prioritize WED download traffic.
Use the measured aggregate upload/download limits as the supported scope.

A later startup/idle regression traced excess QDMA upload credit to a
bucket exponent encoded in bytes instead of KiB. The switch download
meter retained its measured rate. The
[QDMA bucket correction](../airoha-sqm-qdma/README.md) repairs this with an
independent runtime module; a corrected 100 Mbit/s upload after 30 seconds
idle measured 93.87 Mbit/s. The SQM tool applies this correction after HTB
configuration on HG5585F QDMA0.
