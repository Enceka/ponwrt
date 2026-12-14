#include <stdint.h>

#define RX_SLOTS 3000u
#define SLOT_BYTES 2048u
#define FRAME_OFFSET 74u
#define HISTORY_SIZE 64u
#define SUBFRAMES 6u
#define RETRY_LIMIT 100000u
#define RETRY_BIT 0x0800u

struct reception {
	uint32_t pn_low;
	uint32_t pn_high_seq_tid;
	uint32_t stamp;
	uint16_t station;
	uint8_t next;
	uint8_t prior;
	uint32_t signature[SUBFRAMES];
};

_Static_assert(sizeof(struct reception) * HISTORY_SIZE <= 0xa00, "history exceeds reservation");

struct decision {
	uint32_t *slot;
	uint32_t signature;
	int duplicate;
};

static inline struct decision inspect_rx(struct reception *history,
					volatile const uint32_t *rx, unsigned length)
{
	struct decision pass = { 0 };
	uint32_t control, seq, low, high, station, stamp, format, index;
	struct reception *entry;

	if (length < 42 || length > SLOT_BYTES - FRAME_OFFSET ||
	    (rx[0] & 0xf800ffff) != (0x10000000 | (length + FRAME_OFFSET)) ||
	    (rx[1] & 0x9ffff800) != 0x80047800 ||
	    (rx[2] & 0xbfa0e000) != 0x6000 ||
	    (rx[3] & 0x64030000) != 0x10000)
		return pass;

	control = rx[6] & 0xffff;
	seq = rx[8] & 0xfffff;
	station = rx[1] & 1023;
	low = rx[10];
	high = (rx[11] & 0xffff) << 16;
	stamp = rx[14];
	format = rx[4] & 3;
	if ((control & ~RETRY_BIT) != 0xc188 || (seq & 15) || !station ||
	    ((rx[2] ^ seq) & 0xf0000) || !(low | high) ||
	    !!format != !!(rx[3] & (1u << 22)))
		return pass;

	high |= (seq & 0xfff0) | (seq >> 16);
	entry = &history[((seq >> 4) ^ station ^ (seq >> 16)) % HISTORY_SIZE];
	if (format == 0 || format == 3) {
		uint32_t delta = stamp - entry->stamp;

		if (entry->pn_low != low || entry->pn_high_seq_tid != high ||
		    entry->station != station || !(control & RETRY_BIT) ||
		    !delta || delta >= RETRY_LIMIT) {
			for (index = 0; index < SUBFRAMES; index++)
				entry->signature[index] = 0;
			entry->prior = 0;
		} else {
			entry->prior = 1;
		}
		entry->pn_low = low;
		entry->pn_high_seq_tid = high;
		entry->station = station;
		entry->stamp = stamp;
		index = 0;
	} else {
		if (entry->pn_low != low || entry->pn_high_seq_tid != high ||
		    entry->station != station || entry->stamp != stamp ||
		    entry->next >= SUBFRAMES)
			return pass;
		index = entry->next;
	}
	entry->next = format == 0 || format == 1 ? SUBFRAMES : index + 1;
	if ((rx[21] >> 16) != 8 || (rx[22] & 255) != 0x45 ||
	    (rx[23] & 0xff3f0000) || (rx[24] & 0xff00) != 0x1100 ||
	    !(rx[28] >> 16))
		return pass;

	pass.slot = &entry->signature[index];
	pass.signature = (rx[23] & 0xffff) | (rx[28] & 0xffff0000);
	pass.duplicate = entry->prior && (control & RETRY_BIT) &&
			 *pass.slot == pass.signature;
	return pass;
}

#ifndef TDMA_OBSERVER
extern int tdma_enqueue(unsigned id, unsigned length, unsigned addr, unsigned ring);

struct counters {
	uint32_t mode;
	uint32_t remaining;
	uint32_t inspected;
	uint32_t eligible;
	uint32_t matches;
	uint32_t drops;
	uint32_t failures;
	uint32_t probes;
	uint32_t last_ring;
	uint32_t last_offset;
	uint32_t last_zone;
	uint32_t last_length;
	uint32_t last_groups;
};

int retry_enqueue(unsigned id, unsigned length, unsigned addr, unsigned ring)
{
	volatile struct counters *stats = (volatile struct counters *)0x4403f500;
	struct reception *history = (struct reception *)0x4403f600;
	unsigned base = 0x94000000u + id * SLOT_BYTES;
	volatile const uint32_t *rx = (volatile const uint32_t *)(base - 0x40000000u);
	unsigned mode = stats->mode;
	struct decision result;
	int status;

	if ((mode != 1 && mode != 2) || !stats->remaining || id >= RX_SLOTS)
		return tdma_enqueue(id, length, addr, ring);
	stats->remaining--;
	stats->inspected++;
	if (length == 293) {
		stats->probes++;
		stats->last_ring = ring;
		stats->last_offset = addr & 2047;
		stats->last_zone = addr >> 24;
		stats->last_length = rx[0] & 65535;
		stats->last_groups = rx[1] & 0xf800;
	}
	if (ring)
		return tdma_enqueue(id, length, addr, ring);
	result = inspect_rx(history, rx, length);
	if (result.slot) {
		unsigned source = __builtin_bswap16(rx[27]);
		unsigned dest = __builtin_bswap16(rx[27] >> 16);

		if (source < 47600 || source >= 47680 || dest != source + 1000)
			return tdma_enqueue(id, length, addr, ring);
		stats->eligible++;
		if (result.duplicate) {
			stats->matches++;
			if (mode == 2) {
				stats->drops++;
				return -1;
			}
		}
	}
	status = tdma_enqueue(id, length, addr, ring);
	if (status)
		stats->failures++;
	else if (result.slot)
		*result.slot = result.signature;
	return status;
}
#endif
