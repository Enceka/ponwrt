# SQM hardware download backends

`wan.download_backend` selects the hardware location used by `sqm-npu-ctl
apply` for the configured download rate:

| Backend | Hardware path | Coverage |
| --- | --- | --- |
| `lan-ports` (default) | QDMA channel of each DSA LAN port | DSA LAN ports |
| `switch-cpu` (opt-in) | EN7581 switch CPU port egress meter | WAN DSA ingress to Wi-Fi and LAN1 |

Both retain the existing QDMA WAN channel shaper for upload. The switch
backend requires the optional `kmod-airoha-sqm-switch` module and the
topology described in [its README](../../kernel/airoha-sqm-switch/README.md).
The tool loads the installed module on demand. A temporary `.ko` can also
be loaded manually before applying the policy.

On HG5585F CT, QDMA0 HTB configuration also invokes the
[`kmod-airoha-sqm-qdma` bucket correction](../../kernel/airoha-sqm-qdma/README.md).
The existing kernel encodes a byte count as a KiB exponent, making idle
credit 1024 times larger than the requested bucket. The helper corrects
both committed and peak exponents after class creation and rate changes.
The package dependency installs it, and the tool loads it on demand. If
correction fails, the affected class is removed and apply reports failure.
This works with the running kernel; no image or Ethernet driver rebuild
is needed. A corrected 100 Mbit/s upload after 30 seconds idle measured
93.87 Mbit/s with all eight data directions bound in the PPE.

For a HG5585F with WAN `lan3`, an example fixed-rate configuration is:

```sh
uci set sqm-npu.wan.enabled='1'
uci set sqm-npu.wan.wan_ifname='lan3'
uci set sqm-npu.wan.upload='100000'
uci set sqm-npu.wan.download='200000'
uci set sqm-npu.wan.download_backend='switch-cpu'
uci set sqm-npu.wan.autorate='0'
uci commit sqm-npu
sqm-npu-ctl apply
sqm-npu-ctl status
```

Select rates for the actual line. `switch-cpu` currently requires fixed
rates with autorate disabled. An invalid backend, unsupported topology,
busy meter, invalid rate, or unavailable module makes apply fail with an
error. Changing from LAN channel shaping clears previous LAN shapers;
changing back restores the saved switch meter.

Status JSON includes `switch_download.active` and
`switch_download.rate_kbps`, obtained from the running module. When a
second DSA user port gains carrier, the module disables the shared meter;
status then reports inactive. Reapply after restoring the supported
topology. `sqm-npu-ctl stop` clears both QDMA shaping and the switch meter;
switch cleanup failures are returned to the caller.

The switch backend is an aggregate rate limit. Per-host/application
hardware policing and WED queue prioritization remain separate work; see
the module README for the current hardware limitations and measurements.
