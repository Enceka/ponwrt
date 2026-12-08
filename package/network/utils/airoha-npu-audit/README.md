# Airoha NPU audit service

`airoha-npu-audit` controls the ABI v2 auditor on auxiliary cores 4/5/6.
The native CLI and packaged RV32 firmware share the header in
`target/linux/airoha/hg5585f-ct/npu-aux/audit/npu_audit_abi.h`.
The firmware requires the auxiliary NPU, reserved RX16 and PPE DPI kernel
patches. Status gracefully reports unavailable on kernels without them.

The service is disabled by default. Configure `/etc/config/airoha_npu_audit`,
set `global.enabled=1`, then enable/start `/etc/init.d/airoha-npu-audit`.
Reload hot-loads rules while cores keep running; changed thresholds or DPI
mode restart the session. Restart resets counters, events, rules and risk.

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

Rebuild firmware with `npu_audit_build.sh` in the shared ABI directory and
replace `files/npu_audit.bin` only after its section checks, selftests and
emulation pass. Run host CLI regression tests from the repository root on Linux:

```sh
python3 package/network/utils/airoha-npu-audit/tests/test_cli.py
```
