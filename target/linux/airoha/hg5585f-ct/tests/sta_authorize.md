# Controlled-port authorization and NPU RX BA regression

`sta_authorize.c` changes only the selected associated station's
`NL80211_STA_FLAG_AUTHORIZED` through nl80211. It does not deauthenticate
the station, replace its keys, or stop its BA agreements. This exercises
the mt7915 authorization transition independently of an association.
Build the standalone tool with the matching OpenWrt userspace cross
compiler and `-O2 -Wall -Wextra -Werror`, then copy it to the router's
`/tmp/sta_authorize`. No firmware rebuild is involved.

Run commands through a separate wired management connection. Test only
the selected test station. An EXIT trap restores its controlled port:

```sh
trap '/tmp/sta_authorize phy1-ap0 TEST_MAC on' EXIT
/tmp/sta_authorize phy1-ap0 TEST_MAC off
/tmp/sta_authorize phy1-ap0 TEST_MAC on
```

First establish a TCP download with RX BA active for TID 0. Save the
station's `agg_status` and `flags` under
`/sys/kernel/debug/ieee80211/phy1/netdev:phy1-ap0/stations/TEST_MAC/`.
Cycle authorization, save the same files again, and create a **new**
iperf download with four streams. Count the new connection's eight
directional PPE BND slots. Existing flows may retain their BND entries
when the station starts bypassing PPE; they are insufficient for this
regression check.

The unpatched driver retains mac80211 RX BA across the cycle but clears
NPU station state. A new four-stream download then has four WAN-to-Mac
BND entries and no Mac-to-WAN ACK BND entries. On the captured board,
this persists throughout a 45-second transfer. Writing `rx stop 0` to
`agg_status` allows a fresh AddBA and restores all eight entries without
reassociation or router reboot.

Patch 139 requests asynchronous RX BA teardown when an NPU AP station
becomes authorized with existing RX BA agreements. The peer renegotiates
with a current sequence number through the authorized NPU programming
path. Check that the old RX BA is torn down, its new dialog token changes,
and subsequent new connections regain eight BND entries.

`npu_offload_run.py --authorize-cycle-at SECONDS` invokes this helper
during a transfer and records the immediate BA state and event time.
Also run the new-connection test after a cycle; this tests learning of
new entries rather than the survival of entries installed before the
cycle. Finish with the test station authorized and connected normally.
