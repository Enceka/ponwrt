# AN7581 Pure-NPU Multi-Core Traffic Behavior Auditor

Unified RV32IMC bare-metal traffic behavior auditor running on idle NPU cores
4 and 5 (`exp/npu-idle-cores`) with zero ARM64 CPU packet inspection.

## Architecture

- **Kernel exclusive QDMA RX16 (`999-02`)**: Reserves `QDMA0 RX16` (256
  descriptors at `0x84620000`, 512 KiB buffers at `0x84628000`) and
  `QDMA1 RX16` (128 descriptors at `0x846a8000`, 256 KiB buffers at
  `0x846b0000`) inside the 10 MiB `npu-binary@84000000` reserved slice.
  Skips Linux `page_pool` and NAPI attachment and masks all RX16 QDMA IRQ
  banks.
- **Kernel PPE FOE DPI auto-mark (`999-03`)**: Exposes
  `/sys/kernel/debug/ppe/audit_dpi_mode` (`0=off`, `1=L7 ports
  53/80/443/8080/8443`, `2=all bound L4 flows`). When enabled, routes
  `CRSN=0x1b` PCE copies to RX16 via `CDM1/2_CRSN_QSEL[6]` and serializes
  PPE SRAM MMIO against NPU Core 5 using a bounded Peterson lock in uncached
  SHM (`0x84520040`). Disabling restores `CDM1/2_CRSN_QSEL[6]` and sweeps any
  residual `AIROHA_FOE_DPI` bits.
- **NPU Core 5 (`run_core5` in `npu_audit.c`)**: Polls exclusive QDMA0/QDMA1
  RX16 descriptors via the `0x40000000` uncached alias, handles scatter-gather
  (`QDMA_DESC_MORE`) continuation fragments, parses Ethernet/MTK-DSA/VLAN/PPPoE
  + IPv4/IPv6 + TCP/UDP + TLS ClientHello SNI / HTTP Host / DNS QNAME / QUIC
  Initial headers, writes L7 events to the SHM ring (`0x44524000`), and
  immediately clears `AIROHA_FOE_DPI` in PPE SRAM/DRAM once L7 is extracted or
  `max_sample_pkts` (default 8) is reached.
- **NPU Core 4 (`run_core4` in `npu_audit.c`)**: Incrementally scans all 32,768
  PPE FOE entries directly from coherent DRAM (`REG_PPE_TB_BASE(0) - 16384*80`,
  zero `REG_PPE_RAM_CTRL` contention), tracks per-client active flows and
  5-second sliding-window unique destination ports/IPs, emits `PORT_SCAN`,
  `HIGH_FANOUT`, and `FLOW_FLOOD` alerts to the SHM alert ring (`0x44521000`),
  and refreshes GDM1-4 hardware MIB counters every 200 ms.
- **D-Cache safety**: `npu_audit.elf` compiles to `.text`-only (`6710` bytes,
  `.rodata = 0`, `.data = 0`, `.bss = 0`); all mutable state lives on the core
  stack or in uncached SHM (`0x44520000`).

## Build and Verification

```sh
# Cross-compile RV32IMC binary on orb
sh npu_audit_build.sh /tmp/npu-audit-build

# Run native parser, fuzz, and unique-set selftests
cc -O2 -Wall -Wextra -Werror -Wno-unused-function audit_selftest.c -o /tmp/audit_selftest
/tmp/audit_selftest

# Optional Unicorn RV32 emulation
python3 audit_emulate.py /tmp/npu-audit-build/npu_audit.bin
```

## Live CLI Usage

```sh
python3 npu_audit_cli.py --host 192.168.5.1 start npu_audit.bin --dpi-mode 1
python3 npu_audit_cli.py --host 192.168.5.1 status
python3 npu_audit_cli.py --host 192.168.5.1 watch
python3 npu_audit_cli.py --host 192.168.5.1 events
python3 npu_audit_cli.py --host 192.168.5.1 alerts
python3 npu_audit_cli.py --host 192.168.5.1 clients
python3 npu_audit_cli.py --host 192.168.5.1 stop
```

## Live Verification Summary (HG5585F-CT, 2026-12-08)

- **Kernel gate**: `QDMA0 RX16` at `0x84620000` (256 desc) and `QDMA1 RX16` at
  `0x846a8000` (128 desc) reserved with all IRQ banks masked; Wi-Fi MT7916 NPU
  RX, PON (`pon0`), and AMP cores 4-6 operational with zero dmesg errors.
- **L7 extraction & auto-clear (`dpi_mode=1`)**: Extracted real routed
  `HTTP_HOST=npu.http.audit.test` (TCP/8080), `TLS_SNI=npu.tls.sni.test`
  (TCP/8443), and `QUIC_INIT=quic-v1` (UDP/8443) with immediate PPE SRAM
  `AIROHA_FOE_DPI` auto-clear (`3/3` cleared, `busy=0`).
- **Core 4 anomaly alerts**: Detected live 22-port routed scan and emitted
  `PORT_SCAN` alert (`metric=20>=20`) at ~180 full 32K FOE scans/sec.
- **Throughput & stability**: Routed TCP throughput measured `942.82 Mbps`
  (baseline, mode 0), `943.79 Mbps` (mode 1), and `942.78 Mbps` / `941.21 Mbps`
  (mode 2, both flow directions auto-cleared including 1514B scatter-gather
  frames); ARM64 CPU busy stayed ~0.64-0.69%; >3,500 RX16 ring wraparounds
  completed without drops or stalls; 5x start/stop cycles restored
  `CDM1/2_CRSN_QSEL[6]=0x00010106` with `fault_mcause=0` on cores 4-6.
