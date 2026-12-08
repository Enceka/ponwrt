# Airoha NPU audit service

`airoha-npu-audit` controls the ABI v3 auditor on auxiliary cores 4/5/6.
The native CLI and packaged RV32 firmware share the header in
`target/linux/airoha/hg5585f-ct/npu-aux/audit/npu_audit_abi.h`.
The firmware requires the auxiliary NPU, reserved RX16 and PPE DPI kernel
patches. Status gracefully reports unavailable on kernels without them.

The service is disabled by default. Configure `/etc/config/airoha_npu_audit`,
set `global.enabled=1`, then enable/start `/etc/init.d/airoha-npu-audit`.
Reload hot-loads rules while cores keep running; changed thresholds or DPI
mode restart the session. Restart resets counters, events, rules and risk.
The package ships no OAF or watchlist rules and installs an empty
`/etc/airoha-npu-audit/` directory.

```sh
airoha-npu-audit start --dpi-mode 1
airoha-npu-audit status --json
airoha-npu-audit snapshot --json --limit 100
airoha-npu-audit rules-load /tmp/watchlist.rules
airoha-npu-audit stop
```

Text rules contain `type severity value`, with blank lines and `#` comments:

```text
suffix high *.audit.test
exact med login.audit.test
ip med 192.0.2.17/24
port low 8443
```

Types are `suffix`, `exact`, `ip`, `port`; severities are `low`, `med`, `high`
or `1` through `3`. At most 64 rules fit; domains contain at most 87 ASCII
bytes. CIDRs normalize to their network address. Invalid files leave the
active rules unchanged. An empty file clears the watchlist. Odd/even SHM
generation publication allows updates without stopping Core 6. CLI mutations
are serialized by a file lock. SHM snapshots are observations of live producers,
not atomic transactions across cores.

UCI rules use `config rule` sections with `enabled`, `type`, `severity`, `value`.
For example:

```uci
config rule
    option enabled '1'
    option type 'suffix'
    option severity 'high'
    option value 'audit.test'
```

`snapshot` emits compact JSON, including IPv4/IPv6 events, per-client risk,
newest-first event/alert/hit rings, watchlist counters and auxiliary fault
words. `--limit` defaults to 100 and accepts 0..512. Non-ASCII bytes in observed
hostnames are escaped as JSON Unicode byte values. QUIC SNI is observational:
the firmware strips Initial tags without authenticating them.

## External OAF Database

```sh
airoha-npu-audit compile-db /tmp/custom_oaf.cfg /tmp/oaf.db
airoha-npu-audit oaf-load --db /tmp/oaf.db --cfg /etc/airoha-npu-audit/custom_oaf.cfg
airoha-npu-audit oaf-clear
```

`start` and service reload use `/etc/airoha-npu-audit/oaf.db` and
`/etc/airoha-npu-audit/custom_oaf.cfg` by default. Either can be absent. Text
rules extend the database, with text metadata taking priority for an app ID;
duplicate rules for the same app are merged. Missing or empty sources publish
an empty database. Invalid files leave the live database unchanged. `oaf-clear`
clears SHM only; it does not delete imported files. Add those files to
`/etc/sysupgrade.conf` if they should survive a sysupgrade.

The compiler reads `#class` sections and OAF 3.0 application records, including
continued app IDs, case-insensitive host suffixes and `*` wildcards, plaintext
HTTP request-target substrings, TCP/UDP port ranges, and up to four hex byte
checks within the first 16 payload bytes. It reports skipped empty rules and
rules beyond the capture limits. `oaf.db` is a little-endian, CRC-checked
OAFD v1 image with a 384 KiB cap.

Core 6 publishes per-event app/category labels and resets OAF counters at
each generation change. `categories`, `top_apps`, and `sankey_edges` count
captured events and their packet bytes, not whole-flow traffic. The top 64
apps are ranked by sample count and the first 128 IPv4 client/app pairs are
tracked, including unclassified traffic (`app_idx` and `cat_idx` are 65535).
Edge bytes saturate at 4 GiB minus one byte. Core 5 samples at most 63 packets
per flow; an early payload sample does not suppress a later hostname event.

Rebuild firmware with `npu_audit_build.sh` in the shared ABI directory and
replace `files/npu_audit.bin` only after its section checks, selftests and
emulation pass. Run host CLI regression tests from the repository root on Linux:

```sh
python3 package/network/utils/airoha-npu-audit/tests/test_cli.py
```
