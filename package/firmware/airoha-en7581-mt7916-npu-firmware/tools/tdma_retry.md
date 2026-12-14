# HG5585F CT TDMA0 retry experiment

The 2.4 GHz HE20 AP delivered some protected QoS retries twice under a four-stream TCP upload. Both copies were present in completed TDMA0 descriptors before PPE forwarding. The host RX test alone misses hardware-bound traffic.

This standalone experiment runs inside the existing lock 10 trampoline. It uses the buffer ID to access uncached RX data. On CT the enqueue pointer uses the `0x54` alias and the completed descriptor uses the `0x94` physical address. A 293-byte probe started 74 bytes into a 2048-byte slot with RXD length 367 and groups `0x7800`.

Use `RV32_TOOLCHAIN` for the prefix of a GNU RV32-capable toolchain. Run `python3 -B -m unittest test_tdma_retry` with Unicorn installed. For a split build, save the bytes returned by `tdma_retry.build()` on the compiler host and set `TDMA_RETRY_CODE` to that file on the test host. The emulator executes the lock trampoline and candidate with stubbed lock, unlock and enqueue calls. `python3 -B tdma_retry.py LOCKED_IMAGE OUTPUT` requires the exact package output with all three standard options enabled. The regular package build never invokes this generator.

The lab image boots disabled. The software state at offset `0x3f500` in that image contains 32-bit words for mode, remaining calls, inspected calls, eligible probes, matches, drops, enqueue failures, 293-byte observations and the last observed ring, offset, address high byte, RX length and groups. Mode 1 observes and mode 2 suppresses matches until the call budget runs out. Restrict use to an isolated CT with the matching image. The accepted UDP source ports are 47600 through 47679 with destination equal to source plus 1000.

Each of 64 records tracks the first six subframes. Identity includes station, TID, wireless sequence and PN. A repeated reception requires Retry and a different timestamp within 100000 ticks. Only a successful enqueue publishes the IPv4 ID and UDP checksum at that subframe position. Missing starts, longer aggregates and unsupported formats pass through. Hash eviction may let duplicates through. The signature can collide and there is no station key-change notification in the trampoline. These constraints limit the experiment to lab traffic.

CT r43 returned 96888 distinct requests once across five loaded runs, suppressed six matches and recorded no enqueue failures. Twelve rounds of `test_sqm_bound_duplicate.py en0 47650` returned 17342 requests and replies exactly once with no additional matches. The default-service RTT p95 was 104.856 ms. The router was restored to r41 after testing.
