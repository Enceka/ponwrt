#!/bin/sh
set -eu

samples=${1:-60}
interval=${2:-1}

case $samples in
	''|*[!0-9]*) exit 2 ;;
esac
case $interval in
	''|*[!0-9]*) exit 2 ;;
esac

test "$(tr -d '\000' </proc/device-tree/model)" = 'FiberHome HG5585F CT'
command -v devmem >/dev/null

printf '%s\n' 'uptime,p7_before,pse_share,p7_drops,ppe1,ppe2,gdm3,tdma0_ctx,tdma0_dtx,tdma1_ctx,tdma1_dtx,tdma_glo,tdma_done_count,wdma1_rx1_cpu,wdma1_rx1_dma,bm_issued,bm_returned,wpdma_txfree,wpdma_free_token,wdma1_rx1_processed,p7_after'

while [ "$samples" -gt 0 ]; do
	read -r uptime idle </proc/uptime
	set -- "$uptime"
	for register in \
		0x1fb5016c 0x1fb50104 0x1fb5013c \
		0x1fb50160 0x1fb50170 0x1fb5015c \
		0x1fb50808 0x1fb5080c 0x1fb50818 0x1fb5081c \
		0x1fb50a04 0x1fb50fe4 \
		0x1fa06518 0x1fa0651c \
		0x1fa031c4 0x1fa031c0 0x1fa035e4 0x1fa035f8 0x1fa03af4 \
		0x1fb5016c; do
		value=$(devmem "$register" 32)
		set -- "$@" "$value"
	done
	(
		IFS=,
		printf '%s\n' "$*"
	)
	samples=$((samples - 1))
	[ "$samples" -eq 0 ] || sleep "$interval"
done
