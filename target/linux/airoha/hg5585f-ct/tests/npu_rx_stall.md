# MT7916 NPU RX / PSE P7 stall investigation

## Current correction status

- Installed NPU `1647724e...` combines the TDMA length guard
  (`67e8e909dd`) and ordered dual-core queue handoff (`e4a79eeba0`).
  Completed observations include a one-hour P7 sampler and 15/20-minute
  Wi-Fi-to-Wi-Fi transfers without the frozen IQ=128 condition.
- Installed mt76 release 5 includes patch 139 (`a62991a270`), which
  renegotiates existing RX BA agreements after authorization. The
  controlled-port regression now retains both PPE directions.
- TDMA enqueue mutex candidate `c2ac0920...` (`a2f25a35a4`) remains
  default-disabled and is validated through RAM sessions separately.
- Active TCP flows can enter hardware FIN while continuing to transfer.
  Exact conntrack withdrawal recovered the tested flow within 3.4 seconds.
  Patch 998-03 (`4e4d161aff`) corrects cached FIN state at recommit in
  source. Patches 998-04 and mt76 140 add guarded, opt-in reason-aware
  revalidation, with separately compiled objects and packet parser tests.
  A RAM-only kernel relink now validates ten guarded backend commits after
  targeted FIN injection across IPv4 NAT and IPv6 bridge flows. NAND
  retains its installed kernel; natural long-duration FIN remains open.
- A 2.4 GHz IPv4 reverse transfer stopped despite eight BND entries and
  normal P7. Repeat this connection-level case separately from the
  shared P7 freeze; its following IPv6 transfer completed normally.

## History

On 2026-12-02, cross-band traffic from a Mac on 2.4 GHz to a phone on
5 GHz stalled before the evening import of wuziwei's mt76 135/136 and
kernel 948 patches. After that import, a phone-to-Mac IPv6 transfer on
5 GHz stalled with PSE P7 IQ=128, OQ=0 and TDMA1 frozen. The RX firmware
binary is identical on commit `26f0e58534` and current `4f95ae0c10`.

The earlier cross-band event establishes that this failure predates the
wuziwei import. Enabling bridge hairpin offload exposed the affected
Wi-Fi-to-Wi-Fi path. Keep `multicast_to_unicast` out of image defaults
while testing the firmware correction.

The current 5 GHz test configuration has UCI `multicast_to_unicast=1`
with `isolate` unset. Runtime hostapd reports `ap_isolate=1`; the AP bridge
port reports `hairpin_mode=1`, `multicast_to_unicast=1`, `isolated=0`.
This suppresses internal AP station forwarding and permits client traffic
through the bridge hairpin/PPE path. The option is not an image default.

## Captured failure

The live stall had these stable register values:

| Register | Value | Meaning |
| --- | --- | --- |
| `0x1fb5016c` | `0x00800000` | P7 IQ=128, OQ=0 |
| `0x1fb50818` | `0x353` | TDMA1 context |
| `0x1fb5081c` | `0x35d` | TDMA1 DMA cursor |

TDMA1's 1024-entry, 32-byte descriptor ring starts at host address
`0x1e809780`. Entry `0x35c`, immediately before the frozen DMA cursor,
has control word `0x8000ffb6`: completed, length **65462**. Entry `0x35d`
contains an ordinary 1514-byte IPv6 packet addressed to the Mac. Healthy
ring scans found no lengths above 2048.

The malformed entry also has buffer cookie `0x81520000` and packet pointer
`0x942a404a`. Removing the cookie's ownership bit and shifting by 14 gives
buffer ID `0x548`. With 2048-byte buffers starting at `0x94000000`, this
buffer starts at `0x942a4000`: the packet pointer is 74 bytes into it.
That agrees with parsed header length 72 plus the two-byte adjustment.
Adding that offset to the descriptor length gives 65536, which reconstructs
an original 16-bit total RX length of **zero**.

Other observations narrow the investigation:

- All PPE BND entries eventually aged out while P7 remained frozen.
- WDMA1 RX0 cpu=1023, dma=0 matches its healthy idle, primed state.
- WED BM issued-minus-returned=2046 also matches healthy idle. WED TX-free
  notifications and some station counters continued to move.
- mac80211 reported no power-save stations or PS backlog.
- RX BA teardown, station deauthentication, mt76 L1 recovery and full
  recovery failed to clear P7. Full recovery subsequently timed out
  reloading the WLAN firmware. A router reboot restored connectivity.

Raw evidence for this session is in the workspace directory
`build/npu-stall-20261202.Q3ylhm/`, especially `stalled-rings.txt`.

## Firmware defect and correction

The pinned vendor RV32 image has SHA256
`d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af`.
Its function at `0x84005ae6` receives a buffer ID, total RX length, parsed
header length, and band selector. In the TDMA path at `0x84005b50`, it
calculates:

```text
tdma_length = (total_rx_length - parsed_header_length - 2) & 0xffff
```

There is no check before truncation. Total length 0 and header length 72
produce exactly the observed `0xffb6`. The dual-core handoff races below
provide two instruction-level reproductions of a zero RX length. A
deterministic reproduction of the complete P7 hardware stall remains open.

The opt-in correction replaces 20 bytes at file offset `0x5b50`. It
checks the signed subtraction before TDMA submission and branches to the
existing buffer-release path at `0x84005c00` when the result is zero or
negative. Valid 16-bit RX lengths retain the original descriptor and data
memory writes. The firmware size, layout and original files stay intact.

The replacement is expressed in [npu_tdma_length_guard.S](npu_tdma_length_guard.S).
The package generator pins the input checksum and original instruction
bytes. Generated firmware SHA256:
`ca43154ae531139f20dd320757b6e757eb7e4df312531d345721d84a4b817b34`.

## Dual-core handoff races

The fast 5 GHz path uses a 3200-slot software queue shared by core1 and
core2. A slot is eight bytes: a 32-bit buffer ID, a 16-bit RX length and
padding. ID `0xffffffff` means free; any ready ID publishes the packet.
The queue base pointer is stored at NPU address `0x3e902f4c`.

Two independently harmful interleavings exist in the original firmware:

1. Producer at `0x84007ffc` publishes the ready ID, then writes length at
   `0x84008000`. Consumer can observe the ready ID before the length write,
   fetch the old zero length and dispatch the packet with total length 0.
2. Consumer at `0x84008dee` releases the ID, then clears length at
   `0x84008df0`. If the producer wraps around a full queue, it can refill
   the newly free slot before the consumer clears it. That late clear
   erases the next packet's length.

There are no acquire/release fences around either original ownership
transfer. The correction retains both segment sizes (22 and 54 bytes):

- Producer writes length, executes `fence rw,w`, then publishes the ID.
- Consumer observes ready ID, executes `fence r,rw`, reads length, and
  executes `fence rw,w` before releasing the ID. It leaves the old length
  in the free slot; the next producer owns that field and overwrites it.
- Redundant 16-bit truncation after incrementing an already 16-bit index
  is removed to make room. The queue wraps at 3200, below the 16-bit limit.

GNU RV32 assembly for both replacements is in
[npu_pipeline_order.S](npu_pipeline_order.S). The checksum-pinned
`tools/pipeline_order.py` applies them only after the length guard.
Combined firmware SHA256:
`1647724e5886faec6aae0dd721fc537043900e8cd54a0edab032cd91abc52426`.

The [instruction replay](npu_pipeline_replay.py) synchronizes the shared
slot between two Unicorn cores after every instruction. It pauses each
side at every instruction boundary for the two race scenarios. Original
publication produces a zero length in 1/8 schedules; original reuse does
so in 1/17 schedules. Ordered publication/reuse return the correct length
in all 7/16 schedules, and queue-index boundary cases pass. These counts
enumerate the tested interleavings; they are not occurrence probabilities.
Another 60 ordinary traces compare all 32 architectural registers of each
core and the published slot bytes, including buffer and index boundaries.
The replay also connects total=0/header=72 to the original `0xffb6`
descriptor and checks the guarded buffer release.

Run from the PonWrt root:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_pipeline_replay.py \
  package/firmware/airoha-en7581-mt7916-npu-firmware/files/en7581_MT7916_npu_rv32.bin \
  --output /tmp/npu-pipeline-order.bin
python3 target/linux/airoha/hg5585f-ct/tests/npu_tdma_length_replay.py \
  package/firmware/airoha-en7581-mt7916-npu-firmware/files/en7581_MT7916_npu_rv32.bin \
  --candidate /tmp/npu-pipeline-order.bin
```

Enable both `CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y` and
`CONFIG_AIROHA_MT7916_PIPELINE_ORDER=y` for the combined image. Both options
default to disabled. Keep the length guard as the last check before TDMA.

## Reproduce and build

Install Unicorn 2 in the Python environment used for this replay, then
run from the PonWrt root:

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_tdma_length_replay.py \
  package/firmware/airoha-en7581-mt7916-npu-firmware/files/en7581_MT7916_npu_rv32.bin
```

The replay covers both selectors, firmware statistics enabled/disabled,
header sizes, underflow boundaries, ordinary frame lengths and the upper
16-bit RX-length boundary. It checks that valid inputs have identical
TDMA writes and firmware data memory, and invalid inputs release the
buffer once without submitting to TDMA. It also reproduces the original
`0xffb6` descriptor.

The build option defaults to disabled. To enable the correction, set
`CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y` in `.config` and run
`make defconfig`, then build. For an explicit one-off build:

```sh
make package/firmware/airoha-en7581-mt7916-npu-firmware/compile \
  CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y V=s
make -j8 CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y
```

The NPU loads before the writable overlay is mounted. Deploy a complete
image containing the corrected firmware; replacing the overlay file and
rebooting still loads the original code. Verify actual instruction words
after boot, as well as the `/rom` firmware checksum:

```sh
sha256sum /rom/lib/firmware/airoha/en7581_MT7916_npu_rv32.bin
for register in 0x84005b50 0x84005b54 0x84005b58 0x84005b5c 0x84005b60; do
    devmem "$register" 32
done
```

Expected words are `40c805b3 556315f9 e7970ab0 c783ba8f 8b91c6f7`.

## Length-guard board validation, 2026-12-02

Candidate image SHA256:
`01f8d9761a41ae90d90d3944fc4840a4bb02a50238fafd2960c4546b6f5a846d`.
Its kernel and DTB are byte-identical to the previously running
`hg5585f-ct-wz-4f95ae0` image. `sysupgrade -T` accepted it, and a
configuration-preserving upgrade booted the corrected instructions.

The initial eight-case matrix ran for 27 seconds per case:

| Family | Mac to phone P1 / P4 | Phone to Mac P1 / P4 |
| --- | --- | --- |
| IPv4 | 451 / 591 Mbit/s | 432 / 462 Mbit/s |
| IPv6 | 417 / 534 Mbit/s | 407 / 441 Mbit/s |

Each case had two PPE BND entries per stream. A read-only 1 Hz register
sampler collected 250 samples; P7 IQ peaked at 15, with no IQ=128 samples.
CPU was 3.4–3.7% including the sampler's 20 `devmem` reads per second.
The longer tests use 10-second sampling intervals to reduce this overhead.

Two further IPv6 phone-to-Mac runs lasted 180 seconds each: P4 reached
456 Mbit/s at 2.28% CPU; P1 reached 414 Mbit/s at 2.42% CPU. Their combined
received payload was 19.6 GB. A 60-second P4 run with Mac deauthentication
at second 20 completed at 439 Mbit/s, 2.17% CPU. One-second samples showed
the reconnect dip, followed by recovery above 500 Mbit/s at second 23.
The 10-second register sampler collected 60 samples, peak P7 IQ=10.
A subsequent complete scan of both TDMA rings found no length above 2048.

The first files named `guard-crossband-{up,down}-p4-60s` have an incorrect
test label: the passwordless macOS join attempt failed and those transfers
remained on 5 GHz. Exclude them from cross-band results. Cross-band checks
must match the Mac's SSID-specific private MAC against `iw station dump`:
`d6:4a:05:67:ac:16` on 2.4 GHz, `66:e2:9f:68:af:00` on 5 GHz. A neighbour
entry alone persists after disconnect and cannot establish association.

After confirming association with the correct private MAC, four 55-second
P4 cross-band cases passed, each with eight PPE BND entries:

| Family | Mac 2.4 GHz to phone 5 GHz | Phone 5 GHz to Mac 2.4 GHz |
| --- | --- | --- |
| IPv4 | 160 Mbit/s, 4.71% CPU | 165 Mbit/s, 1.04% CPU |
| IPv6 | 165 Mbit/s, 5.40% CPU | 161 Mbit/s, 1.55% CPU |

P7 returned to IQ=2, OQ=0 after each transfer, and TDMA1 context and DMA
cursors matched. The Mac was then restored to `Lnpo_5G` and its association
was checked on `phy1-ap0`.

The firmware package also compiled successfully with the option disabled;
the installed firmware then matched the original SHA256. The length guard
is committed as `67e8e909dd`. The subsequent queue correction addresses
the two zero-length producer/consumer interleavings described above.

## Combined queue-order and length-guard board validation

The combined image is `pipeline-order.itb`, SHA256
`f7c1b3349ff8f50e630214157bae539c3d4bb407e313e851567cab9d0d426256`.
Its kernel and DTB are byte-identical to the guard-only image. FIT hashes
and extracted squashfs firmware match, and `sysupgrade -T` accepted it.
Both options disabled also compile and install the original firmware hash.

Build with both corrections enabled:

```sh
make package/firmware/airoha-en7581-mt7916-npu-firmware/compile \
  CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y CONFIG_AIROHA_MT7916_PIPELINE_ORDER=y V=s
make -j8 CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y CONFIG_AIROHA_MT7916_PIPELINE_ORDER=y
```

The combined-image validation boot ID was `f491abc7-878f-4b6c-af8b-10182f9c33df`.
The `/rom` firmware hash matches the combined hash above. Aligned reads
at `0x84007ff8`, `0x84007ffc`, `0x84008000`, `0x84008dd0`,
`0x84008dec`, and `0x84008df0` return respectively:

```text
00979223 0310000f 0137a023 0230000f 000f0001 c3840310
```

Use aligned 32-bit reads; `devmem 0x84008dee 32` faults.

### Startup-dependent PPE binding

The first combined-image boot had the phone associated first (AID 1)
and the Mac second (AID 2). Only Mac-to-phone entries bound: one BND per
stream. Reverse P4 traffic ran at 417 Mbit/s and 21.86% CPU for 180 seconds,
without a P7 stall. Those results exercise only one offloaded direction.

A guard-only boot with Mac first (AID 1) and phone second (AID 2) reached
468 Mbit/s reverse P4, eight BND entries, 1.95% CPU. Reflashing the exact
same combined image and joining the Mac first reached 429 Mbit/s, eight
BND entries, 1.80% CPU. Startup/association state therefore needs its own
PPE binding investigation. The current combined-image boot supports both
directions; check BND counts during each test rather than using throughput
alone to judge offload.

### Final matrix on the combined image

Eight 16-second cases all had two BND entries per stream:

| Family | Mac to phone P1 / P4 | Phone to Mac P1 / P4 |
| --- | --- | --- |
| IPv4 | 441 / 572 Mbit/s | 446 / 475 Mbit/s |
| IPv6 | 438 / 561 Mbit/s | 396 / 440 Mbit/s |

CPU ranged from 1.91% to 3.47%. A subsequent 120-second IPv6 reverse P4
transfer reached 447 Mbit/s and received 6.70 GB. It had seven BND entries
and 8.51% CPU: one direction of one stream stayed on the CPU. All transfers
completed and P7 returned to IQ=2, OQ=0 with equal TDMA1 cursors.

An additional 180-second IPv6 reverse P4 run reached 433 Mbit/s, received
9.73 GB and used 1.99% CPU. Six snapshots from seconds 10 through 161 each
had all eight BND entries. This run exercises the fully offloaded reverse
path for the longer interval. Its evidence uses the prefix `order-long-`.

A 60-second IPv6 reverse P4 transfer with Mac deauthentication at second
20 reached 412 Mbit/s, eight BND entries and 2.15% CPU. One-second samples
showed 38 Mbit/s at second 20, a low interval through second 23, then
93 Mbit/s at second 24 and 447 Mbit/s at second 25.

Four confirmed 30-second cross-band P4 cases each had eight BND entries:

| Family | Mac 2.4 GHz to phone 5 GHz | Phone 5 GHz to Mac 2.4 GHz |
| --- | --- | --- |
| IPv4 | 156 Mbit/s, 4.22% CPU | 164 Mbit/s, 1.68% CPU |
| IPv6 | 155 Mbit/s, 5.26% CPU | 162 Mbit/s, 1.55% CPU |

Association, DHCP address and the scoped en0 route were checked before
cross-band tests. The Mac was restored to `Lnpo_5G` afterward. Across this
batch the five-second sampler collected 100 rows, with peak P7 IQ=13 and
no IQ=128 samples. Raw files use the prefix `order-final-` in the evidence
directory. Queue-order correction and its replays are committed as
`e4a79eeba0`.

After the additional long run, both complete TDMA rings (2048 descriptors)
had no lengths above 2048; the largest was 1434. At 22:51 CST, P7 was
`0x00020000`, TDMA1 context and DMA cursor both `0x2`, and router-to-Mac
and router-to-phone pings each returned 3/3. A Mac ping bound to en0 and
source `192.168.5.100` returned 5/5. The boot ID was unchanged.

## Remaining validation and observation

The two software queue races and TDMA length underflow have instruction
reproductions and corrections. Continue long-duration board testing for
the intermittent hardware P7 stall, and investigate startup-dependent
one-direction PPE binding separately. Keep both firmware options opt-in
and keep `multicast_to_unicast` out of image defaults during this testing.

Sample on the router with:

```sh
sh npu_p7_sample.sh 60 10 > /tmp/npu-p7.csv
```

The sampler only reads registers. Preserve the ring and register state
first if another stall occurs; the failed recovery sequence above should
not be repeated as an automatic watchdog.

A temporary one-hour sampler was started on the combined-image boot at
22:52 CST (PID 9947, 360 samples, 10-second interval). It writes
`/tmp/npu-pipeline-order-observation.csv` and
`/tmp/npu-pipeline-order-observation.err`. Its process and first row were
checked. It changes no configuration and performs no recovery action.

## Follow-up without rebuilding the router image, 2026-12-03

At approximately 23:27 CST on December 2, reading the switch's complete
debugfs regmap register file was followed by a router hang and reboot.
That space contains invalid holes returning `DEADBEEF`. The investigation
no longer dumps that file. The earlier one-hour observation ended at this
point; no pstore crash record was recovered. This interruption is recorded
separately from the P7 failure. Current boot ID:
`342ecdec-c994-4525-ba59-ac9912011582`. The running NPU firmware remains
the combined length-guard and queue-order hash `1647724e…`.

Six further 16-second IPv6 reverse P4 tests returned 384–451 Mbit/s,
2.59–3.45% CPU, and eight distinct data BND slots in each snapshot. A
subsequent sixteen-test, six-second reverse P4 sweep also had eight BND
slots in every test. The first eight sweep cases overlapped WAN SQM
tests, so their throughput includes concurrent traffic. Deduplicate by
slot when combining `/ppe/bind` and `/ppe/entries`.

A real `wifi down radio1` / `wifi up radio1` cycle was checked to remove
the AP interface. `wifi reload` alone had retained associations and is
unsuitable for reproducing startup association order. With the Mac's
Wi-Fi off, the phone rejoined first (AID 1); after the Mac joined, it had
AID 2. The saved `phone-first-ap-clients.json` and
`phone-first-ap-after-mac.json` record these states. After discovering
the phone's new IPv6 address, two 24-second IPv6 P4 tests measured:

| Direction | TCP receive | CPU | Data PPE BND slots |
| --- | ---: | ---: | ---: |
| Phone to Mac | 489.22 Mbit/s | 2.07% | 8 |
| Mac to phone | 517.84 Mbit/s | 1.92% | 8 |

All eight data direction rules reported `hw_mask=3`, `state=installed`,
and `errno=0`. Thus association order alone did not reproduce the earlier
single-direction state. Capture the NPU BA/auth timing, packet reason
and WCID mapping during a future failing startup before changing those
paths. The possible BA-before-authorization sequence remains a hypothesis.

The read-only sampler was restarted as PID 6291 with 360 samples at ten
seconds, writing `/tmp/followup-p7.csv`. Its first 236 samples span
2363.58 seconds with maximum sampled P7 IQ 2; no frozen IQ=128 occurred.
Workspace snapshots are saved as `followup-p7-partial.csv`. Wireless
restarts and the SQM tests occurred within this observation.

## Concurrent TDMA enqueue candidate

Upstream wuziwei commits
[`070baa3d4094`](https://github.com/wuziwei/ponwrt-ZN504-HG5585F/commit/070baa3d4094a0da0e8a0dc9f03559e2f8ec4f1c)
and
[`4d6021a2b6d2`](https://github.com/wuziwei/ponwrt-ZN504-HG5585F/commit/4d6021a2b6d25f87a527b4ec29068c2ada42329f)
introduced the shared TDMA enqueue mutex, buffer-index guard and doorbell
fence. Author: wuziwei <wuziwei@users.noreply.github.com>. Those commits
provided the mutex trampoline approach and its firmware entry points.
This tree independently assembles the candidate, pins its input checksum,
composes it after the existing queue/length fixes, and adds an acquire
fence immediately after obtaining the lock.

The original `tdma_tx_enq` at `0x8400a82e` reads the software producer
cursor at `0x8400a84c`, fills that ring slot, writes the MMIO doorbell at
`0x8400a8f2`, and stores the next software cursor at `0x8400a8f6`.
It contains no mutex. The instruction replay
[`npu_tdma_enqueue_replay.py`](npu_tdma_enqueue_replay.py) executes two
producers with shared ring/cursor memory after every instruction. For
each TDMA selector, 33 of 61 tested pauses lose one enqueue: both calls
return success but publish only one descriptor and cursor advance.

The opt-in `CONFIG_AIROHA_MT7916_TDMA_ENQUEUE_LOCK` candidate adds a
160-byte trampoline at `0x8403f000`, above the highest per-core stack
top `0x84038000` and within the first 256 KiB of the loader's 2 MiB
instruction region. It uses existing
firmware hardware lock/unlock routines `0x8400476e` / `0x840047d6` with
lock ID 10. It checks buffer ID <3000 and length 1..2047; an invalid
buffer ID returns zero to avoid passing it to the caller's packet-free
path, while an invalid length returns -1 for the valid buffer to be freed.
The firmware allocator uses the same 3000-buffer bound. Descriptor writes
are fenced before the TDMA doorbell, and the critical section is fenced
after lock acquisition and before unlocking.

The candidate preserves both descriptors in all 97 tested pauses for
each selector, including lock contention. It also passes 70 buffer/length
boundary cases. The replay models the existing hardware lock routine as
an exclusive owner; it tests the trampoline and original enqueue machine
instructions. GNU RV32 assembly in
[`npu_tdma_enqueue_lock.S`](npu_tdma_enqueue_lock.S) matches all 160
generator bytes. Candidate SHA256:
`c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339`.

```sh
python3 target/linux/airoha/hg5585f-ct/tests/npu_tdma_enqueue_replay.py \
  package/firmware/airoha-en7581-mt7916-npu-firmware/files/en7581_MT7916_npu_rv32.bin
make package/firmware/airoha-en7581-mt7916-npu-firmware/compile \
  CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD=y \
  CONFIG_AIROHA_MT7916_PIPELINE_ORDER=y \
  CONFIG_AIROHA_MT7916_TDMA_ENQUEUE_LOCK=y V=s
```

Only the standalone NPU package was built. Default-disabled package
compilation still installs the original vendor checksum. No router image
was rebuilt. The new candidate has not been loaded on the board. The
current driver has no firmware reload/remove teardown; its early probe
loads NPU firmware before overlay mount. Installing this package in the
overlay and rebooting therefore retains the ROM image's NPU code.
Runtime deployment needs a controlled NPU stop/reload mechanism or an
early-boot firmware source. Do not overwrite live instructions while
cores are running. Continue the existing queue/length firmware's P7
observation while implementing a safe deployment path.

### Completed observation and installed SQM packages

The restarted sampler completed all 360 rows over 3610.83 seconds. Across
both P7 reads in each row, peak IQ was 7; no IQ=128 freeze occurred.
`followup-p7-final.csv` preserves the complete observation. A final
180-second phone-to-Mac IPv6 P4 transfer measured 473.14 Mbit/s and 1.96%
CPU. Six snapshots at 28-second intervals each showed eight distinct
data BND slots; P7 stayed at IQ=2 in these snapshots and TDMA1 cursors
continued moving. At 01:27 CST the same boot had nearly two hours uptime;
router-to-Mac and router-to-phone pings each returned 3/3.

The optional switch CPU download meter was developed and measured during
this follow-up. Its module, `sqm-npu` control tool and LuCI view were built
as independent packages and installed on the board. Module-on-demand
loading, apply/status/stop, invalid rates, autorate conflict, invalid WAN
index and active-module unload restoration passed. Aggregate WAN download
at 40/100/200 Mbit/s measured 37.54/93.71/185.28 Mbit/s to Wi-Fi; LAN1 at
100 Mbit/s measured 93.77 Mbit/s. Disabling the meter restored 941.24 Mbit/s.
See [the module's validation notes](../../../../../package/kernel/airoha-sqm-switch/README.md).
The original `sqm-npu.wan.enabled=0` configuration was restored after
testing, with CPU meter zero and global accounting `0x104`. Installed
versions: `kmod-airoha-sqm-switch` 6.18.60-r2, `sqm-npu` 1-r2 and
`luci-app-sqm-npu` 2.1.0-r4.

A subsequent intentional reboot of the unchanged router image tested
phone-first association after a complete startup. Boot ID:
`7cb06221-3560-4e1a-8bc4-dff34a3f2421`. The Mac Wi-Fi remained off until
the phone was associated; after joining, the phone had AID 1 and the Mac
AID 2. The first IPv6 reverse P4 test measured 225.39 Mbit/s at 2.07% CPU;
the forward test measured 491.12 Mbit/s at 1.79% CPU. Both had eight data
BND slots. The lower reverse rate occurred with full binding and needs
separate radio/traffic observation. Files `fullboot-phone-first-*` retain
association, CPU, iperf and rule evidence. No missing direction appeared
in this startup test. Installed SQM packages survived the reboot, with
SQM disabled and its optional module unloaded as configured.

### TDMA mutex candidate loaded through RAM attachment

The candidate with SHA256
`c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339`
was subsequently booted on the board using an external RAM attachment to
the existing recovery kernel. The kernel bytes and built-in initramfs
were unchanged. NAND/ECC were disabled in the temporary DT. Both queue
ordering instructions and the mutex trampoline were read back on board.
See [npu_ram.md](npu_ram.md) for the reproducible preparation and restore
procedure. The installed NAND NPU remains the queue/length correction
`1647724e5886faec6aae0dd721fc537043900e8cd54a0edab032cd91abc52426`.

The first RAM candidate boot completed WAN IPv4 P4 upload/download at
266.58/940.14 Mbit/s with eight data BND entries in each direction.
The saved partial P7 observation has 329 rows with peak IQ 2; no IQ=128
freeze appeared. A subsequent complete scan of both TDMA descriptor
control arrays had maximum length 94 after the traffic stopped.

The second RAM boot (`1cf591cb-b8dc-4af0-8745-30a76b9033ca`) captured the
open binding failure during a 90-second WAN-to-Mac IPv4 P4 test. Before
deauthentication only the four WAN-to-Mac data directions were BND;
the four Mac-to-WAN ACK directions were missing. All eight software
flowtable directions already showed `hw_mask=3 state=installed errno=0`.
The sampled data BND counts were `[4,4,8,8,8]`: Mac deauthentication at
wall-clock second 25 restored the missing entries. This transfer averaged
506.34 Mbit/s at 7.62% CPU, with P7 IQ 2 and the same boot throughout.
Evidence: `mutex-ram-kick2/` in the investigation evidence directory.

Binding recovery and throughput recovery differed. After that kick the
client reported approximately 2–6 Mbit/s for over 20 seconds, then about
27 Mbit/s, before reaching 934 Mbit/s at reported interval second 67.
The client intervals exclude the three-second iperf omit period; the
kick is timed from process launch. Preserve the complete JSON when
comparing reconnect latency. This case remains open separately from P7.

An independently compiled mt76 module with patch 137 was then loaded in
a third RAM session (`1001ec93-ce71-40e5-8765-f973db023153`). Its SHA256
was `d767d80546bda68812666207795a4da915eadda26b8b382c9ca0321bee437e3a`.
The read-only `npu_ppe` view counts reasons 00–1f and distinguishes missing
station, unauthorized station, absent vif and absent backend at the 0f
learning gate. Forwarding behavior is unchanged. All four rejection
counters stayed zero in the following tests:

| RAM candidate IPv4 P4 case | Received Mbit/s | CPU | Data BND samples |
| --- | ---: | ---: | --- |
| 5 GHz WAN download, 60 s | 725.82 | 5.65% | 8 in all five |
| 5 GHz WAN download, kick at 25 s, 90 s | 801.09 | 5.43% | 8 in all five |
| 5 GHz WAN download after fresh association, 45 s | 941.22 | 6.11% | 8 in all five |
| 5 GHz WAN upload, 40 s | 259.68 | 4.82% | 8 in all five |
| 2.4 GHz WAN download, 30 s | 165.68 | 1.52% | 8 in all five |
| 2.4 GHz WAN upload, 30 s | 162.00 | 1.60% | 8 in all five |
| 5 GHz WAN download after AP reload, 60 s | 900.65 | 6.07% | 8 in all five |

In the 90-second kick test, throughput recovered to about 780 Mbit/s six
reported intervals after the kick's low interval, reached 943 Mbit/s,
then briefly dropped again before settling around 938 Mbit/s. Full
binding persisted in every captured snapshot. Rate-reached events were
delivered to the backend (`learn=93` by the first snapshot), with all
station/backend gates zero. This session did not reproduce the missing
direction. Final P7 was IQ 2 in every completed test, with no frozen
queue observed. Raw evidence uses `mutex-diag-*` prefixes. Runs with
unassigned source addresses or attempted traffic before AP reload
finished failed before a transfer and are excluded from the table.

The phone was absent from these RAM sessions after the first recovery
initramfs DHCP startup failed. This batch therefore covers wireless/WAN
and reassociation; the candidate still needs a long fully bound
Wi-Fi-to-Wi-Fi run with the phone. The lifecycle helper now restarts
dnsmasq after interface readiness and verifies UDP port 67, addressing
the DNS-only early-start process. The diagnostic session was restored
to NAND using SSH reboot and a volatile U-Boot reset; the completed
lifecycle is recorded in `npu-ram-board-1796237994382753000/`.

The next diagnostic RAM cold boot (`93cacdf2-d72e-4e1a-8608-c0e003c15df9`)
started DHCP successfully before the Mac joined. Its first completed
WAN IPv4 reverse P4 transfer measured 738.59 Mbit/s, 6.43% CPU and eight
data BND entries in all five snapshots. The four-minute sampler completed
120 rows over 244.66 seconds, with peak IQ 2. Files use
`mutex-diag-cold2-*` and `mutex-diag-cold-p7.csv`. An attempted same-Mac
IPv6 bridge transfer was locally routed and is excluded from wireless
results. A further independent mt76 build adds patch 138's selectable
UNB-slot reason counters to correlate a future missing direction with
its own packet reasons, rather than only global reason totals.

Patch 138's module was independently built and tested in another RAM
session. Module SHA256:
`5aa93965062d4f6f98098b9b64e46c537249210b2ad4478736287462b175b5c6`.
The initial watch selection was disabled (`0xffff`). Selecting the ICMP
UNB slot `0x528` and sending five Mac-to-WAN-router pings produced one
`watch_reason_0d` and four `watch_reason_0e` increments, with zero other
watched reasons. Selection was returned to `0xffff`. This validates the
per-slot observation path without changing hardware binding policy.
The same boot's WAN reverse P4 test measured 940.34 Mbit/s, 5.13% CPU,
eight data BND entries in all five snapshots and final P7 IQ 2. Evidence:
`mutex-watch-*`. The diagnostic modules and mutex candidate were only
loaded in RAM; the installed NAND firmware and module were retained.

### Reproduced authorization / RX BA mismatch and correction

The next follow-up reproduced a specific cause of missing ACK-direction
binding on the installed NAND system, boot
`2a9efa46-f72d-40e0-9d73-b79fe281f3ae`. A baseline 60-second WAN reverse
P4 transfer measured 938.77 Mbit/s, 5.43% CPU and eight data BND entries
in every snapshot. The Mac had active RX BA on TIDs 0, 2 and 6.

Using the standalone [sta_authorize.c](sta_authorize.c) nl80211 helper,
the test revoked and restored only the Mac's controlled-port authorization.
The station stayed associated and mac80211 retained all three RX BA
agreements with the same dialog tokens. The existing mt7915 driver sent
`WLAN_FUNC_SET_WAIT_DEL_STA` when authorization was revoked, clearing the
NPU's station state. On authorization gain it only set `npu_authorized`;
there was no BA replay or fresh negotiation.

A **new** 45-second reverse P4 transfer then had exactly four data BND
entries throughout: WAN-to-Mac bound, Mac-to-WAN ACK directions absent.
It measured 919.19 Mbit/s and 8.14% CPU. The NPU `ppe_learn` count stayed
at 18 rather than learning the new ACK directions. This reproduces the
one-direction symptom without reboot or deauthentication. Evidence:
`nand-auth-cycle.txt` and `nand-auth-down/`.

With the station already authorized, writing `rx stop 0` to its mac80211
`agg_status` requested a fresh TID 0 BA agreement. A new 40-second reverse
P4 transfer then regained eight BND entries in all five snapshots,
932.69 Mbit/s and 5.58% CPU (`nand-ba-recover-down/`). This is a recovery
for the BA/binding mismatch; P7 stayed healthy throughout these tests.

Patch 139, committed as `a62991a270`, requests asynchronous teardown of
preexisting RX BA agreements when an NPU AP station becomes authorized.
It covers both BA accepted before initial authorization and BA retained
across a revoked/restored controlled port. The peer renegotiates with a
current SSN through the authorized RX_START path. It avoids restoring a
stale original SSN from a long-running agreement. Stations without an
existing RX BA and non-NPU devices retain their current behavior.

The patched module was independently built and booted in RAM with the
**same queue/length NPU binary as NAND**, SHA256 `1647724e...`, to isolate
the BA correction from the separate TDMA mutex candidate. Module SHA256:
`3c88c75fc2996eee1cec88cfd5f9d1f210c186beb9dd8b651f3c563f82158a71`.
RAM boot ID: `e9bf8fcf-6cbd-4452-a472-6784401675fe`.

| Patched module regression | Received Mbit/s | CPU | Data BND |
| --- | ---: | ---: | --- |
| 5 GHz download, authorization cycle during 60 s | 819.61 | 3.97% | 8 in all five samples |
| 5 GHz new download after authorization cycle, 45 s | 889.75 | 4.94% | 8 in all five samples |
| 5 GHz new download after another cycle, 18 s | 874.14 | 5.11% | 8 in all four samples |
| 5 GHz new upload after another cycle, 18 s | 267.29 | 4.12% | 8 in all four samples |
| 2.4 GHz new download after authorization cycle, 30 s | 163.80 | 1.59% | 8 in all five samples |

Immediate post-authorization `agg_status` showed the old RX BA removed;
later snapshots showed newly negotiated RX BA dialog tokens. All learning
gate rejection counters remained zero. P7 ended at IQ 2 throughout.
The new-connection tests ensure that entries installed before the cycle
cannot hide a missing learning path. Reproduction instructions are in
[sta_authorize.md](sta_authorize.md); evidence uses `auth-ba-*` prefixes.

The independently built `kmod-mt7915e` release 5 was then installed on
the NAND system through apk, after a simulated transaction checked its
kernel and mt76 dependencies. The packaged, stripped module SHA256 is
`ddd8974ed9785acc96d2f58093c11f86475ae67a0f860fff34423c5c197f0222`.
A normal reboot loaded it on boot
`edeb804c-0f3a-40f3-a7d3-e83b459e50ed`; both radios, the new diagnostic
view and the original NPU firmware SHA256 `1647724e...` were verified.
The first 30-second WAN download measured 874.24 Mbit/s, 5.24% CPU and
eight data BND entries throughout. A subsequent authorization cycle with
the SQM 100 Mbit/s aggregate meters enabled retained eight BND entries
in both upload and download tests. The 90-row P7 sampler covered 183.14
seconds and peaked at IQ 2. The phone remained absent, so phone-based
Wi-Fi-to-Wi-Fi regression after installing the BA correction is pending.
The original disabled SQM configuration was restored after each test.

A subsequent SQM regression captured an independent QDMA upload issue:
its stored token balance exceeds the configured bucket after activation
and grows again while idle. At a 100 Mbit/s limit, one upload averaged
120.67 Mbit/s over 20 measured seconds before settling near 94 Mbit/s.
Manual one-shot priming recovered the expected short-run rate and
retained all eight BND slots, but waiting eight seconds after priming
reproduced a 114.37 Mbit/s average over a 25-second upload. The production
SQM hook experiment was removed, release 2 restored and the optional
experimental QDMA package removed from the router. Details and evidence
are in [the QDMA experiment](../../../../../package/kernel/airoha-sqm-qdma/README.md).

After restoring the original SQM disabled configuration and unloading
both SQM test modules, a new one-hour read-only P7 observation was started
on NAND boot `edeb804c-0f3a-40f3-a7d3-e83b459e50ed`: PID 14518, 360 rows
at 10-second intervals, `/tmp/ba-fix-p7.csv` and `/tmp/ba-fix-p7.err`.
Its live process and first row were checked. It performs no recovery or
configuration changes. Fetch the CSV before any subsequent reboot.

### Installed BA correction: phone matrix and one-hour observation

The phone returned on 5 GHz with IPv4 `192.168.5.112` and IPv6
`fdad:5fa7:2bd4:0:379a:54aa:3125:5d72`. On the same installed NAND boot,
mt7915 release 5 and NPU `1647724e...`, the following 30-second tests ran
after three omitted seconds. Up means Mac to phone; down means phone
to Mac. No P7 freeze occurred and each test ended at IQ 2.

| Family | Direction | Streams | Receive Mbit/s | CPU | Data BND |
| --- | --- | ---: | ---: | ---: | --- |
| IPv4 | Up | 1 | 377.58 | 3.07% | 2 throughout |
| IPv4 | Up | 4 | 506.09 | 2.88% | 8 throughout |
| IPv4 | Down | 1 | 366.77 | 2.79% | 2 throughout |
| IPv4 | Down | 4 | 395.95 | 2.77% | 8 throughout |
| IPv6 | Up | 1 | 411.27 | 3.02% | 2 throughout |
| IPv6 | Up | 4 | 545.33 | 3.10% | 8 throughout |
| IPv6 | Down | 1 | 337.89 | 3.29% | 2 throughout |
| IPv6 | Down | 4 | 384.45 | 6.61% | 8,8,8,7,7; one FIN |

The last test exposed an active-flow transition out of BND, after both
directions initially bound. Its four TCP streams continued transferring.
The missing entry was present as FIN at slot `0x1e0`, not UNB. This is
recorded separately from the startup BA mismatch.

A subsequent 900-second IPv6 reverse P4 transfer measured 416.65 Mbit/s
and 4.61% CPU. The Mac's controlled-port authorization was cycled at
wall-clock second 300 without reassociation. All eight data entries
remained bound through that event. At about ten minutes, one phone-to-Mac
entry (`0x1f78`, destination port 54974) changed to FIN and stayed there:
22 snapshots with eight BND, followed by ten snapshots with seven BND
and one FIN. No data UNB entry appeared. The same boot completed the
transfer, and final P7 was IQ 2.

The simultaneous AP tcpdump captured 20000 frames with zero kernel drops.
It includes 19496 phone-to-Mac frames on port 54974, predominantly normal
ACK/data and PSH/ACK packets. None of the 20000 captured packets had TCP
FIN or RST set. Reason `0x10` in `npu_ppe` rose to roughly two million
while that data direction remained FIN. The 98K host learning gate only
calls the backend for reason `0x0f`, so subsequent data in FIN state does
not revalidate the installed software flow. A bounded, opt-in revalidation
candidate is being tested separately; the installed release 5 is retained.

The one-hour sampler completed all 360 rows over 3611.59 seconds, covering
the phone matrix, the 15-minute reverse transfer and SQM tests. Maximum
sampled P7 IQ was 13, with no frozen IQ=128. CSV and empty error log were
retrieved before the next RAM boot. Raw evidence:
`auth-ba-hour.csv`, `ba-fix-w2w-v*`, `ba-fix-w2w-long.pcap` and
`ba-fix-w2w-long-packet-events.json` in the investigation directory.

The attempted Mac switch to the 2.4 GHz SSID failed in `networksetup`
while retaining the old 5 GHz association. That run is excluded from
cross-band results. Future cross-band tests must check the AP station
interface after joining before starting traffic.

SQM upload idle credit was traced to the QDMA byte-bucket exponent using
KiB units. Commits `aa369bba9f` and `162d0d787e` provide an independent
runtime module and SQM integration. After 30 seconds idle, configured
40/100/200 Mbit/s upload/download measured 37.65/37.50, 94.05/93.65 and
183.89/184.61 Mbit/s, with eight data BND entries throughout. A 100 Mbit/s
upload with no omitted startup interval measured 92.42 Mbit/s over 25
seconds. Installed packages are `sqm-npu` release 4 and the QDMA correction
module release 2; both SQM modules were unloaded and the original disabled
configuration restored. See the QDMA module README for full provenance,
guard checks and register evidence. No kernel or whole image was rebuilt.

### FIN fallback recovery experiment on the unchanged RAM kernel

RAM boot `22e85ba9-0ee8-4d97-973c-45e07cf7ae80` retained the pinned
recovery kernel and NPU `1647724e...`, with an independently built mt7915
module SHA256 `82a96d31981e6c681a68895c38be391dfeba42a4811a59ab6ce6deddec952df5`.
The temporary module added a default-disabled `npu_fin_relearn` switch.
When enabled, ordinary IPv6 TCP data with ACK set and SYN/FIN/RST clear
could call the existing authorized-station/PPE learning path for reason
`0x10`. ACK-only, IPv6 extension headers and real FIN/RST were excluded.

During a new reverse P4 transfer, FIN naturally appeared at elapsed
412.649 seconds in slot `0x218`, phone port 5201 to Mac port 58616.
Enabling the candidate on that same connection did **not** restore BND.
There were over 921000 revalidation attempts with all station/backend
gate rejection counters zero. Selecting watch hash `0x218` confirmed
that reason `0x10` belonged to the actual FIN slot. The switch was
returned to disabled and the watch selection restored to `0xffff`.
The failed patch was removed from the main tree; its patch, module and
private FIT remain only in the evidence directory. The main mt76 package
stays at release 5. Directly widening the learning reason gate is not the
chosen fix.

A targeted conntrack withdrawal then recovered the existing TCP stream.
At board uptime 925.87 seconds, exactly one entry was deleted using its
**original** tuple (Mac port 58616 to phone port 5201). By uptime 929.28,
the same PPE slot `0x218` and reverse slot `0x1b4c` were BND again. Eight
consecutive observations over the next 23 seconds retained both BND
entries, and P7 remained IQ 2. The recreated flowtable original direction
was now phone to Mac, reflecting the first packet after withdrawal.
After the failed receive candidate had already been disabled, 28-second
CPU snapshot intervals while FIN persisted measured roughly 10–13%.
Following the targeted withdrawal and a transition interval, subsequent
intervals measured 1.3–1.7% with both selected data directions BND.

For manual reproduction, obtain the current original tuple from
`conntrack -L` and restrict deletion to that exact connection:

```sh
conntrack -D -f ipv6 -p tcp \
  -s ORIGINAL_SOURCE -d ORIGINAL_DESTINATION \
  --sport ORIGINAL_SOURCE_PORT --dport ORIGINAL_DESTINATION_PORT
```

This is a measured local recovery for an active flow stuck in FIN. The
P7 stall recovery remains a separate investigation. The hardware/software
flow lifecycle needs further diagnosis to explain why direct backend
revalidation failed while withdrawing/recreating the flow succeeded.
Raw before/after state, deletion output and timing are under
`fin-ram-recovery-live/`; the first delete using the reply tuple matched
zero connections and changed no state.

Source inspection found why the failed candidate kept submitting FIN:
`airoha_ppe_foe_flow_entry_update()` copies the hardware IB1, including
FIN state, into `e->data.ib1` during statistics polling.
`airoha_ppe_foe_insert_entry()` subsequently matches that same installed
flow and commits `e->data` without restoring BIND. Thus a wider receive
gate alone submits the cached FIN state again. Withdrawing conntrack
destroys that template and recreates a fresh BIND template, matching the
observed local recovery.

Patch `998-03-net-airoha-reset-cached-state-before-rebinding-flow.patch`
restores BIND at the matched-flow commit point. It leaves flow removal's
separate INVALID commit intact and does not widen the receive reason gate.
The patch was checked against the existing kernel source without rebuilding
the kernel. A complete receive/backend runtime correction remains pending;
the installed kernel and mt7915 release 5 are retained.

The RAM transfer completed all 1200 seconds at 421.53 Mbit/s and 4.78%
CPU. Of its 43 data snapshots, 33 had eight BND entries and ten had
seven BND plus one FIN; none had UNB. After the targeted withdrawal,
the remaining snapshots retained full binding. The concurrent P7 sampler
completed 180 rows over 905.76 seconds, with peak IQ 14 and an empty
error log. Final P7 was IQ 2 on the same boot. Evidence:
`fin-ram-recovery-live/transfer/` and `fin-ram-p7.csv`.

### Verified cross-band matrix with the installed BA correction

The Mac joined `Lmpo` on 2.4 GHz, with its station verified on
`phy0-ap0`, before each 45-second P4 test with three omitted seconds.
The phone remained on 5 GHz. All five snapshots in every test had
eight data BND entries, zero FIN and zero UNB. The controlled port was
cycled on the 2.4 GHz interface before each reverse transfer.

| Family | Direction | Receive Mbit/s | CPU | Final P7 IQ |
| --- | --- | ---: | ---: | ---: |
| IPv4 | Mac 2.4 GHz to phone 5 GHz | 156.26 | 5.75% | 2 |
| IPv4 | Phone 5 GHz to Mac 2.4 GHz | 6.87 | 1.48% | 2 |
| IPv6 | Mac 2.4 GHz to phone 5 GHz | 149.17 | 6.18% | 2 |
| IPv6 | Phone 5 GHz to Mac 2.4 GHz | 150.23 | 1.70% | 2 |

The IPv4 reverse transfer stopped delivering data after about two
reported seconds; its remaining intervals were zero. All four sockets
used the correct Mac 2.4 GHz address, `192.168.5.136`. Both directions
stayed bound throughout and P7 continued normally. The following IPv6
transfers completed on the same association. Investigate this
connection-level stall separately from the frozen shared P7 queue.
The Mac was restored to `Lnpo_5G`, and its station was checked on
`phy1-ap0`. Raw evidence uses `ba-fix-cross-band-verified-*` prefixes.

The RAM lifecycle then restored NAND boot
`a4328b71-24a0-46b7-8f78-a9de1a6558f1`. Both radios, installed mt7915
release 5 (`ddd8974e...`), NPU `1647724e...` and disabled
`sqm-npu.wan.enabled=0` were verified. Neither SQM module was loaded.
The failed receive candidate was absent from the installed module.

### Per-connection FIN recovery helper

[`npu_fin_recover.py`](npu_fin_recover.py) resolves either packet
direction to the current conntrack **original** tuple. It requires a
matching hardware FIN entry and both installed software directions,
with no closing, dying or teardown flag. NAT, nonzero zones, ambiguous
connections and closing TCP states are rejected. Its default operation
only records a recovery plan; `--withdraw` deletes that exact TCP
conntrack and observes both directions returning to BND for up to
15 seconds. It performs no station reset, global flush or periodic action.

```sh
python3 npu_fin_recover.py --ssh /path/to/router-ssh \
  --source-port DATA_SOURCE_PORT --destination-port DATA_DESTINATION_PORT \
  DATA_SOURCE_IP DATA_DESTINATION_IP /path/to/new-evidence-directory
# Repeat with --withdraw and a new evidence directory to apply the plan.
python3 -m unittest npu_fin_recover_test.py
```

The supplied addresses/ports describe the observed data direction;
the helper selects the original tuple itself. Evidence includes the
conntrack and software/hardware tables, boot identity, P7 and exact
deletion command. This helper covers an individual flow in FIN; shared
P7 queue recovery continues through the separate firmware investigation.

### TDMA mutex candidate: completed phone-to-Mac long transfer

RAM boot `b079c9cc-6c72-4bff-9925-1393b9f18235` combines the opt-in
enqueue mutex NPU `c2ac0920...` with mt7915 release 5, unstripped module
SHA256 `3c88c75fc2996eee1cec88cfd5f9d1f210c186beb9dd8b651f3c563f82158a71`.
The recovery kernel bytes remain `3dbb2b8d...`; NAND is disabled in the
temporary device tree. The failed FIN-revalidation module is absent.

The phone-to-Mac 5 GHz IPv6 P4 transfer completed 1200 measured seconds
after three omitted seconds, receiving **530.05 Mbit/s at 2.54% CPU**.
All 43 snapshots contained eight distinct data BND entries and zero FIN
or UNB. Cycling the Mac controlled port at wall-clock second 300 retained
full binding. The boot remained unchanged and final P7 was IQ 2.

The simultaneous sampler completed 240 rows over 1209.75 seconds, with
peak P7 IQ 14 and an empty error log. Evidence is under
`mutex-ba-phone-v6-down-long/` and `mutex-ba-p7.csv`. This adds the
previously missing long Wi-Fi-to-Wi-Fi runtime case for the mutex
candidate. It remains a default-disabled RAM experiment.

The same boot then completed the following cross-band tests, all with
zero omitted seconds. The Mac's 2.4 GHz association and address were
checked before starting. Each snapshot retained two BND entries for P1
or eight for P4, with zero FIN/UNB. All measured zero-data durations were
zero and final P7 was IQ 2.

| Family | Direction | Streams | Seconds | Receive Mbit/s | CPU |
| --- | --- | ---: | ---: | ---: | ---: |
| IPv4 | Phone 5 GHz to Mac 2.4 GHz | 4 | 40 | 157.31 | 5.05% |
| IPv4 | Phone 5 GHz to Mac 2.4 GHz, authorization cycle at 15 s | 4 | 60 | 154.65 | 5.51% |
| IPv4 | Phone 5 GHz to Mac 2.4 GHz | 1 | 45 | 162.16 | 5.72% |
| IPv4 | Mac 2.4 GHz to phone 5 GHz | 4 | 30 | 159.70 | 9.83% |
| IPv6 | Phone 5 GHz to Mac 2.4 GHz | 4 | 30 | 158.94 | 5.98% |

The earlier IPv4 connection stall did not recur in this batch. After
restoring the Mac to 5 GHz, an IPv4 Mac-to-phone P4 transfer completed
60 seconds at 539.40 Mbit/s and 4.47% CPU, again with eight BND entries,
zero FIN/UNB and zero measured data outage. Raw files use
`mutex-cross-band-*` and `mutex-ba-phone-v4-up-p4/` prefixes.

The next reverse test was interrupted at the user's request to pause
pure wireless testing. Its directory is marked `interrupted.txt` and
excluded from completed results; the planned subsequent IPv6 test was
not started. Traffic and the read-only capture were stopped before the
lifecycle helper restored NAND boot
`3664a17d-8162-439c-9553-31bae17be341`. Installed mt7915 `ddd8974e...`,
NPU `1647724e...`, disabled SQM, absent SQM modules and final P7 IQ 2
were checked. Mac-to-router and router-to-Mac Wi-Fi pings both passed
3/3. No RAM session remains active.

Pure wireless tests are paused. Further single-client work can cover
Wi-Fi-to-wired FIN recovery, startup/reauthorization and hardware SQM.
The separate `wifi/offload-fixes` branch collects the five wireless
corrections and their independent checks on baseline `4f95ae0c10`;
its `WIRELESS_OFFLOAD_FIXES.md` records deployment status and dependencies.

### Single Wi-Fi client to wired WAN: NAND authorization regression

The installed NAND boot `3664a17d-8162-439c-9553-31bae17be341` completed
an IPv4 wired-WAN-to-Mac-5-GHz P4 transfer for 600 measured seconds after
three omitted seconds. The wired peer was bound to `en4` at
`192.168.6.231:55914`; the Mac Wi-Fi sockets used `en0`,
`192.168.5.100`, with the peer route through the router. This uses one
wireless client and continues the pause on pure wireless tests.

Receive throughput was **939.94 Mbit/s at 5.35% CPU**. The Mac controlled
port was revoked and authorized at elapsed second 120.32. All 22 snapshots
retained eight data BND entries, zero FIN and zero UNB. Measured total and
longest data outages were both zero. The 22 P7 samples had peak IQ 2;
final P7 was also IQ 2 and the boot did not change. Evidence is under
`single-client-wan-fin-baseline/`.

This run did not produce a live FIN event. The new guarded backend and
mt76 caller are source candidates, documented with their independent
checks and runtime acceptance cases in [npu_fin_backend.md](npu_fin_backend.md).
Both source patches applied with zero fuzz, reproduced the compiled source
and passed strict checkpatch without adding signatures. Separate PPE and
mt7915 NPU object compilation and 4045 actual C parser evaluations passed,
including a UBSan run. The kernel source/object was restored after the
independent check. The normal mt76 package target then built release 6
with the default-off caller; candidate objects, module, APK and build log
are in `fin-guarded-source/`. NAND retains release 5.

The router retains installed mt7915 release 5, NPU `1647724e...` and
disabled SQM (`sqm-npu.wan.enabled=0`). No kernel, firmware image or
package was replaced by this source validation. The original aggregate
SQM correction remains installed and its verified rates are documented
in `package/kernel/airoha-sqm-qdma/README.md`.

### Guarded FIN backend runtime verification

The RAM relink procedure and full results are in
[npu_fin_backend.md](npu_fin_backend.md). Boot
`d476cdea-0dcb-4ac3-8385-806e9511c330` combined only the rebuilt PPE object,
mt7915 r6 and installed NPU `1647724e...`. The complete original embedded
initramfs was retained, NAND was disabled, and a test-only exact-slot FIN
injection interface was available under the driver's PPE lock.

Five IPv6 payload recoveries added exactly five guarded backend commits,
and five IPv4 NAT payload recoveries added five more. Observed BND
transitions took 0.211–0.376 seconds. An ACK-only FIN injection added no
guarded commits despite reason-aware submissions. Completed connections
subsequently cleared their PPE and conntrack entries. Single-client
IPv6 upload/download and controlled-port cycling retained all eight BND
entries, zero FIN/UNB and zero per-stream data outage in scheduled samples.
No second wireless device was used.

An earlier 600-second IPv4 run also exposed one stream stopping while
others continued. The runner now records per-stream outages and terminates
its owned iperf process if SSH observation fails. Preserve that failure
as a separate connection-level investigation; its P7 remained IQ 2.

Both RAM lifecycles restored NAND successfully. The final installed boot
is `c04b0ddf-872d-4097-836c-33a9beeef30d`, mt7915 remains
`ddd8974e...`, NPU remains `1647724e...`, SQM remains disabled with its
modules unloaded, and P7 is IQ 2. The Mac is authorized on 5 GHz with
Wi-Fi `.100` and wired LAN1 `.120`. No runtime FIN candidate was installed
on NAND, and no RAM session remains active.
