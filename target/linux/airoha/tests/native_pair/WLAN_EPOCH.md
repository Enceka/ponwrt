# Routed WLAN station epoch regression

Patch 964 retains the routed WLAN fix from commit `0940a3a`, with hunk
positions adjusted for the kernel prepared through patch 960. It samples
the destination station epoch before publishing a candidate and checks it
again before hardware binding. The patch has no firmware or mac80211 ABI
change. The existing bridge and physical Ethernet paths retain their own
admission rules.

Run the standalone regression against the prepared kernel containing 964:

```sh
python3 -B target/linux/airoha/tests/native_pair/verify_wlan_epoch.py \
  --source /path/to/prepared/linux --output /path/to/new/results
```

For source stored in the build VM, add `--orb-machine ponwrt` and pass the
VM source path. The runner reads two production files, extracts the real
80-byte FOE layouts and six complete functions, and compiles them with the
test harness. It leaves the input source unchanged. Python 3 and Clang are
required; `--cc` selects the compiler.

The 502 cases cover IPv4/IPv6, TCP/UDP, both bands, WCIDs 1/127/128/150,
blocked admission and binding, stale candidates after numeric WCID reuse,
republication with a fresh epoch, zero candidate epoch, epoch exhaustion,
radio independence, invalid WDMA destinations, driver stopping, and the
existing bridge, physical Ethernet and legacy paths. Publication failures
must leave the hash bucket empty; rejected binding must preserve its row
and attempted-row cursor.

Normal and ASan/UBSan builds run the same cases. Six compiled negative
controls must fail assertions: missing admission sampling, missing zero
epoch rejection, stale WCID acceptance, ignored blocked state, exhausted
epoch reuse and aliased radio epochs. The harness substitutes locks,
software lists and the hardware commit boundary. Unrelated optical checks
are inert stubs; no optical test runner or controller is required.

`report.json` records source and test hashes, extracted function names,
case count and negative-control results. Logs and extracted C accompany it.
Kernel compilation and device traffic validation are separate checks.
