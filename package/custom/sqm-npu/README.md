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

Select rates for the actual line. Release 5 also supports `autorate=1`
with `switch-cpu`. It reads WAN RX bytes for download load and updates the
same switch meter; upload continues using WAN TX and the QDMA shaper.
The appended backend argument defaults to `lan-ports` for older daemon
command lines. A switch daemon checks that the initial meter matches its
base rate, bounds downloads to 64–1000000 kbit/s, and stops meter writes
when the active rate becomes zero. Reapply after a topology guard disables
the meter. An invalid backend, unsupported topology,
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
The verified native per-flow meter fields, SDK sources and integration
checks are recorded in [NATIVE_METERS.md](NATIVE_METERS.md).

## Autorate validation, 2026-12-03

Only the release 5 userspace package was compiled. It ran from `/tmp` on
the RAM test kernel with the existing switch and QDMA helper modules.
`sqm-npu-ctl start` with `autorate=1` generated `lan3` for both directions
and `switch-cpu` as the final daemon argument. NAND configuration was not
modified. All tests used one 5 GHz client and a wired WAN peer.

With base upload/download 100000/40000 kbit/s, an intentionally unavailable
ICMP reflector exercised the loss branch: download fell to the 14000
kbit/s floor while upload remained 100000. A 60-second P4 transfer measured
15.43 Mbit/s and 3.85% CPU, retaining eight BND entries and no per-stream
zero-data interval. After traffic stopped the idle branch raised download
to 35374 kbit/s within the observation window.

A reachable reflector with normal 5/12 ms thresholds measured loaded RTT
51–63 ms versus 0.7 ms idle, causing the delay branch to reduce download
to its floor. This meter alone leaves substantial queueing delay; per-flow
AQM remains separate work. A second run with explicit 1000/2000 ms test
thresholds isolates the increase branch and reaches the 42000 kbit/s
ceiling. Those relaxed thresholds are test inputs, not recommended defaults.
That 30-second P4 run measured 39.26 Mbit/s with eight BND entries and no
stream outage; its idle observations then returned to exactly 40000 kbit/s.

Disabling the meter during the daemon's idle period left it disabled in
all twelve subsequent one-second observations. The actual C dispatch
function also passes normal and UBSan tests for threshold suppression,
switch/QDMA selection, failed reads/writes and ownership loss:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/sqm_autorate_test.py
```

Raw captures use `sqm-r5-*` in workspace
`build/npu-stall-20261202.Q3ylhm/`.
