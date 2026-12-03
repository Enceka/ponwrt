// SPDX-License-Identifier: GPL-2.0-only
/*
 * Zero-fork, direction-aware C11 autorate + time-window MAC guard daemon.
 * Rates go to the offloaded QDMA shapers (airoha_qos.c) and the flowtable
 * SQM through /dev/nf_sqm; counters come from the port statistics, which
 * include PPE-forwarded traffic.
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/time.h>
#ifdef __linux__
#include <sys/timex.h>
#endif
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define STATE_OUT_PATH			"/var/run/sqm-npu-autorate.state"
#define STATE_TMP_PATH			"/var/run/sqm-npu-autorate.state.tmp"
#define GUARD_FLAG_PATH			"/var/run/sqm-npu-mac-guard.enable"
#define HIST_FLAG_PATH			"/var/run/sqm-npu-hist.flag"
#define HIST_LOCK_PATH			"/etc/sqm-npu/history/.zbh.lock"

#define MAX_PORTS			8
#define MAX_REFLECTORS			8

#ifndef ZTE_CORE_MULTICALL
#error "sqm-npu-autorate is an applet of the sqm-npu multicall binary"
#endif

#include "zte_core.h"

#ifdef ZTE_CORE_MULTICALL
extern int sqm_npu_ctl_main(int argc, char **argv);
extern int sqm_hist_lock_acquire(void);
extern void sqm_hist_lock_release(int tok);
extern const char *zc_rel_path(const char *abs_path, char *buf, size_t buf_sz);
#endif

struct icmp_echo_pkt {
	uint8_t type;
	uint8_t code;
	uint16_t csum;
	uint16_t id;
	uint16_t seq;
	uint64_t sent_ns;
};

struct port_set {
	char names[MAX_PORTS][32];
	int tx_fds[MAX_PORTS];
	int count;
	bool switch_download;
};

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t monotonic_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ms_interruptible(uint32_t ms)
{
	struct timespec req;

	if (g_stop)
		return;
	req.tv_sec = ms / 1000U;
	req.tv_nsec = (long)(ms % 1000U) * 1000000L;
	nanosleep(&req, NULL);
}

static int current_minute_stamp(void)
{
	time_t now = time(NULL);
	struct tm lt;

	if (localtime_r(&now, &lt) == NULL)
		return -1;
	return lt.tm_wday * 1440 + lt.tm_hour * 60 + lt.tm_min;
}

static void maybe_sync_mac_policies(int *last_min_stamp)
{
	if (access(GUARD_FLAG_PATH, F_OK) != 0)
		return;

	int cur_stamp = current_minute_stamp();
	if (cur_stamp < 0 || cur_stamp == *last_min_stamp)
		return;
	*last_min_stamp = cur_stamp;

#ifdef ZTE_CORE_MULTICALL
	char *av[] = { "sqm-npu-ctl", "sync-mac-policy", NULL };
	(void)sqm_npu_ctl_main(2, av);
#else
	pid_t pid = fork();
	if (pid == 0) {
		char *av[] = { "/usr/sbin/sqm-npu-ctl", "sync-mac-policy", NULL };
		execv(av[0], av);
		_exit(127);
	} else if (pid > 0) {
		int st = 0;
		(void)waitpid(pid, &st, 0);
	}
#endif
}

struct hist_flush_state {
	uint64_t last_flush_ns;
	uint64_t last_check_ns;
	int      last_ymd;
	bool     pre_midnight_done;
};

static void invoke_hist_flush(bool force)
{
#ifdef ZTE_CORE_MULTICALL
	if (force) {
		char *av[] = { "sqm-npu-ctl", "hist-flush", "--force", "--quiet", NULL };
		(void)sqm_npu_ctl_main(4, av);
	} else {
		char *av[] = { "sqm-npu-ctl", "hist-flush", "--quiet", NULL };
		(void)sqm_npu_ctl_main(3, av);
	}
#else
	pid_t pid = fork();
	if (pid == 0) {
		if (force) {
			char *av[] = { "/usr/sbin/sqm-npu-ctl", "hist-flush",
				       "--force", "--quiet", NULL };
			execv(av[0], av);
		} else {
			char *av[] = { "/usr/sbin/sqm-npu-ctl", "hist-flush",
				       "--quiet", NULL };
			execv(av[0], av);
		}
		_exit(127);
	} else if (pid > 0) {
		int st = 0;
		(void)waitpid(pid, &st, 0);
	}
#endif
}

static bool hist_clock_is_synced(void)
{
#ifdef __linux__
	struct timex tx;

	memset(&tx, 0, sizeof(tx));
	if (adjtimex(&tx) < 0)
		return false;
	return (tx.status & STA_UNSYNC) == 0;
#else
	return true;
#endif
}

static void maybe_flush_mac_history(struct hist_flush_state *hs, bool force)
{
	uint64_t now_ns = monotonic_ns();

#ifdef ZTE_CORE_MULTICALL
	char flag_rel[384];
	const char *flag_path = zc_rel_path(HIST_FLAG_PATH, flag_rel, sizeof(flag_rel));
#else
	const char *flag_path = HIST_FLAG_PATH;
#endif
	if (force) {
		/*
		 * Synchronize with cmd_stop_policy() under .zbh.lock and re-verify
		 * HIST_FLAG_PATH so shutdown SIGTERM + stop never double-flushes.
		 */
#ifdef ZTE_CORE_MULTICALL
		int ltok = sqm_hist_lock_acquire();
		if (access(flag_path, F_OK) == 0) {
			invoke_hist_flush(true);
			hs->last_flush_ns = now_ns;
		}
		sqm_hist_lock_release(ltok);
#else
		int lfd = open(HIST_LOCK_PATH, O_RDWR | O_CLOEXEC);
		if (lfd >= 0) {
			while (flock(lfd, LOCK_EX) != 0 && errno == EINTR)
				;
		}
		bool still_active = (access(flag_path, F_OK) == 0);
		if (lfd >= 0) {
			(void)flock(lfd, LOCK_UN);
			close(lfd);
		}
		if (still_active) {
			invoke_hist_flush(true);
			hs->last_flush_ns = now_ns;
		}
#endif
		return;
	}

	if (!hist_clock_is_synced())
		return;

	time_t now = time(NULL);
	struct tm lt;
	int year;
	if (localtime_r(&now, &lt) == NULL)
		return;
	year = lt.tm_year + 1900;
	if (year < 2024 || year > 2099)
		return;

	bool near_midnight = (lt.tm_hour == 23 && lt.tm_min == 59) ||
			     (lt.tm_hour == 0 && lt.tm_min == 0);
	uint64_t check_iv_ns = near_midnight ? 1000000000ULL : 30000000000ULL;
	if (hs->last_check_ns != 0 && (now_ns - hs->last_check_ns) < check_iv_ns)
		return;
	hs->last_check_ns = now_ns;

	FILE *fp = fopen(flag_path, "r");
	if (!fp)
		return;
	unsigned int flush_min = 360U;
	(void)fscanf(fp, "%u", &flush_min);
	fclose(fp);

	int ymd = year * 10000 + (lt.tm_mon + 1) * 100 + lt.tm_mday;
	if (hs->last_flush_ns == 0) {
		hs->last_flush_ns = now_ns;
		hs->last_ymd = ymd;
		return;
	}

	bool do_flush = false;
	bool do_force = false;

	if (lt.tm_hour == 23 && lt.tm_min == 59 && lt.tm_sec >= 50 &&
	    !hs->pre_midnight_done) {
		hs->pre_midnight_done = true;
		do_flush = true;
		do_force = true;
	} else if (hs->last_ymd > 0 && ymd != hs->last_ymd) {
		hs->last_ymd = ymd;
		hs->pre_midnight_done = false;
		do_flush = true;
		do_force = true;
	} else if (flush_min > 0U &&
		   (now_ns - hs->last_flush_ns) >= (uint64_t)flush_min * 60000000000ULL) {
		do_flush = true;
		do_force = false;
	}

	if (do_flush) {
		invoke_hist_flush(do_force);
		hs->last_flush_ns = now_ns;
	}
}

static uint16_t icmp_checksum(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t sum = 0;

	while (len > 1) {
		sum += ((uint32_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len == 1)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return htons((uint16_t)~sum);
}

static void init_port_set(struct port_set *ps, const char *csv, bool switch_download)
{
	char buf[256];
	char *save = NULL;
	char *tok;

	memset(ps, 0, sizeof(*ps));
	ps->switch_download = switch_download;
	for (int i = 0; i < MAX_PORTS; i++)
		ps->tx_fds[i] = -1;

	if (!csv || !csv[0] || strcmp(csv, "none") == 0)
		return;

	snprintf(buf, sizeof(buf), "%s", csv);
	for (tok = strtok_r(buf, ", ", &save);
	     tok && ps->count < MAX_PORTS;
	     tok = strtok_r(NULL, ", ", &save)) {
		char sys_path[128];
		int idx = ps->count;

		snprintf(ps->names[idx], sizeof(ps->names[idx]), "%s", tok);
		snprintf(sys_path, sizeof(sys_path),
			 "/sys/class/net/%s/statistics/%s_bytes", tok,
			 switch_download ? "rx" : "tx");
		ps->tx_fds[idx] = open(sys_path, O_RDONLY | O_CLOEXEC);
		ps->count++;
	}
}

static void close_port_set(struct port_set *ps)
{
	for (int i = 0; i < MAX_PORTS; i++) {
		if (ps->tx_fds[i] >= 0) {
			close(ps->tx_fds[i]);
			ps->tx_fds[i] = -1;
		}
	}
}

static uint64_t read_port_set_tx_bytes(const struct port_set *ps)
{
	uint64_t sum = 0;

	for (int i = 0; i < ps->count; i++) {
		char buf[40];
		ssize_t n;

		if (ps->tx_fds[i] < 0)
			continue;
		n = pread(ps->tx_fds[i], buf, sizeof(buf) - 1, 0);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		sum += strtoull(buf, NULL, 10);
	}
	return sum;
}

static int write_qos_rate(const struct port_set *ps,
			  uint32_t target_kbps, uint32_t current_kbps,
			  uint32_t base_kbps, uint32_t min_kbps,
			  uint32_t max_kbps)
{
	uint32_t diff, thresh;
	bool force_edge;
	bool any_ok = false;

	if (ps->count <= 0 || target_kbps == 0)
		return -1;
	if (ps->switch_download &&
	    (sqm_qos_switch_rate(&current_kbps) < 0 || !current_kbps))
		return -1;

	force_edge = (target_kbps != current_kbps) &&
		     ((base_kbps > 0U && target_kbps == base_kbps) ||
		      (min_kbps > 0U && target_kbps == min_kbps) ||
		      (max_kbps > 0U && target_kbps == max_kbps));
	if (!force_edge) {
		diff = target_kbps > current_kbps ?
		       (target_kbps - current_kbps) : (current_kbps - target_kbps);
		thresh = (current_kbps * 3U) / 100U;
		if (thresh < 200U)
			thresh = 200U;
		if (diff < thresh)
			return 0;
	}

	if (ps->switch_download)
		return sqm_qos_switch_download(ps->names[0], target_kbps) == 0 ? 1 : -1;

	for (int i = 0; i < ps->count; i++) {
		if (sqm_qos_set_rate(ps->names[i], target_kbps) == 0)
			any_ok = true;
	}
	return any_ok ? 1 : -1;
}

static void sync_plcr_caps(uint32_t up_kbps, uint32_t down_kbps,
			   uint32_t bt_pct, uint32_t bulk_pct)
{
	uint32_t bt_kbps = 0, bulk_kbps = 0;
	char cmd[192];
	int len;

	if (down_kbps > 0U && bt_pct > 0U) {
		bt_kbps = (uint32_t)(((uint64_t)down_kbps * (uint64_t)bt_pct) / 100ULL);
		if (bt_kbps < 64U)
			bt_kbps = 64U;
	}
	if (down_kbps > 0U && bulk_pct > 0U && bulk_pct < 100U) {
		bulk_kbps = (uint32_t)(((uint64_t)down_kbps * (uint64_t)bulk_pct) / 100ULL);
		if (bulk_kbps < 128U)
			bulk_kbps = 128U;
	}

	len = snprintf(cmd, sizeof(cmd),
		       "config bw_up_kbps=%u bw_down_kbps=%u ds_bt_rate_kbps=%u ds_bulk_rate_kbps=%u\n",
		       up_kbps, down_kbps, bt_kbps, bulk_kbps);
	if (len <= 0 || (size_t)len >= sizeof(cmd))
		return;

	(void)zc_sqm_cmd(cmd, (size_t)len);
}

static void
autorate_sample_counters(const struct port_set *wan_ports,
			 const struct port_set *lan_ports,
			 uint64_t *prev_ul_b, uint64_t *prev_dl_b,
			 uint64_t *prev_ns, uint64_t now_ns,
			 uint64_t *dt_ns_out,
			 uint64_t *d_ul_out, uint64_t *d_dl_out)
{
	uint64_t dt_ns = (now_ns > *prev_ns) ? (now_ns - *prev_ns) : 1000000000ULL;
	uint64_t ul_b = read_port_set_tx_bytes(wan_ports);
	uint64_t dl_b = read_port_set_tx_bytes(lan_ports);

	*dt_ns_out = dt_ns ? dt_ns : 1000000000ULL;
	*d_ul_out = (ul_b >= *prev_ul_b) ? (ul_b - *prev_ul_b) : 0ULL;
	*d_dl_out = (dl_b >= *prev_dl_b) ? (dl_b - *prev_dl_b) : 0ULL;
	*prev_ul_b = ul_b;
	*prev_dl_b = dl_b;
	*prev_ns = now_ns;
}

static void autorate_idle_recover_step(const struct port_set *wan_ports,
				       const struct port_set *lan_ports,
				       uint32_t base_up, uint32_t base_down,
				       uint32_t min_up, uint32_t max_up,
				       uint32_t min_down, uint32_t max_down,
				       uint32_t ds_bt_mode,
				       uint32_t ds_bt_pct, uint32_t ds_bulk_pct,
				       uint32_t *cur_up, uint32_t *cur_down,
				       uint32_t *applied_up, uint32_t *applied_down,
				       uint32_t *applied_plcr_up,
				       uint32_t *applied_plcr_down,
				       uint64_t *last_plcr_ns, uint64_t now_ns)
{
	if (base_up > 0U && (*cur_up != base_up || *applied_up != base_up)) {
		uint32_t next_up = *cur_up;

		if (next_up < base_up) {
			next_up += (base_up - next_up + 3U) / 4U;
			if (next_up > base_up)
				next_up = base_up;
		} else {
			next_up = base_up;
		}
		int wr = write_qos_rate(wan_ports, next_up,
					    *applied_up, base_up, min_up,
					    max_up);
		if (wr >= 0) {
			*cur_up = next_up;
			if (wr > 0)
				*applied_up = next_up;
		}
	}
	if (base_down > 0U && (*cur_down != base_down || *applied_down != base_down)) {
		uint32_t next_down = *cur_down;

		if (next_down < base_down) {
			next_down += (base_down - next_down + 3U) / 4U;
			if (next_down > base_down)
				next_down = base_down;
		} else {
			next_down = base_down;
		}
		int wr = write_qos_rate(lan_ports, next_down,
					    *applied_down, base_down, min_down,
					    max_down);
		if (wr >= 0) {
			*cur_down = next_down;
			if (wr > 0)
				*applied_down = next_down;
		}
	}

	if (ds_bt_mode == 1U || ds_bt_mode == 3U) {
		bool at_base = (base_up == 0U || *applied_up == base_up) &&
			       (base_down == 0U || *applied_down == base_down);
		bool plcr_dirty = (*applied_plcr_down != *applied_down) ||
				  (*applied_plcr_up != *applied_up);
		uint32_t pdiff = *applied_down > *applied_plcr_down ?
				 (*applied_down - *applied_plcr_down) :
				 (*applied_plcr_down - *applied_down);
		if (plcr_dirty &&
		    (at_base ||
		     (base_down > 0U &&
		      pdiff >= (*applied_plcr_down * 15U) / 100U &&
		      (now_ns - *last_plcr_ns) >= 15000000000ULL))) {
			sync_plcr_caps(*applied_up, *applied_down,
				       ds_bt_pct, ds_bulk_pct);
			*applied_plcr_up = *applied_up;
			*applied_plcr_down = *applied_down;
			*last_plcr_ns = now_ns;
		}
	}
}

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif

static int open_icmp_socket(bool *is_raw)
{
	struct timeval tv = { .tv_sec = 0, .tv_usec = 800000 };
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP);
	if (fd >= 0) {
		*is_raw = false;
		if (SOCK_CLOEXEC == 0)
			(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		return fd;
	}
	fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
	if (fd >= 0) {
		*is_raw = true;
		if (SOCK_CLOEXEC == 0)
			(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		return fd;
	}
	return -1;
}

static uint32_t
probe_icmp_rtt_us(int fd, bool is_raw, struct in_addr dst,
		  uint16_t ident, uint16_t seq)
{
	struct sockaddr_in addr;
	struct icmp_echo_pkt req;
	struct pollfd pfd;
	uint64_t t0, deadline;

	if (fd < 0)
		return 0;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = dst;

	memset(&req, 0, sizeof(req));
	req.type = 8;
	req.code = 0;
	req.id = htons(ident);
	req.seq = htons(seq);
	t0 = monotonic_ns();
	req.sent_ns = t0;
	req.csum = icmp_checksum(&req, sizeof(req));

	if (sendto(fd, &req, sizeof(req), 0,
		   (struct sockaddr *)&addr, sizeof(addr)) < 0)
		return 0;

	deadline = t0 + 750000000ULL;
	while (!g_stop) {
		uint8_t rbuf[160];
		struct sockaddr_in from;
		socklen_t flen = sizeof(from);
		uint64_t now = monotonic_ns();
		int timeout_ms;
		ssize_t n;
		size_t off = 0;

		if (now >= deadline)
			break;
		timeout_ms = (int)((deadline - now) / 1000000ULL);
		if (timeout_ms < 1)
			timeout_ms = 1;

		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		if (poll(&pfd, 1, timeout_ms) <= 0)
			break;

		n = recvfrom(fd, rbuf, sizeof(rbuf), MSG_DONTWAIT,
			     (struct sockaddr *)&from, &flen);
		if (n <= 0)
			break;
		if (from.sin_addr.s_addr != dst.s_addr)
			continue;

		if (is_raw) {
			if (n < 28)
				continue;
			off = (size_t)(rbuf[0] & 0x0fU) * 4U;
		}
		if ((size_t)n < off + 8U)
			continue;
		if (rbuf[off] != 0)
			continue;
		if (!is_raw) {
			uint16_t rseq;

			memcpy(&rseq, rbuf + off + 6, sizeof(rseq));
			if (ntohs(rseq) != seq)
				continue;
		} else {
			uint16_t rid, rseq;

			memcpy(&rid, rbuf + off + 4, sizeof(rid));
			memcpy(&rseq, rbuf + off + 6, sizeof(rseq));
			if (ntohs(rid) != ident || ntohs(rseq) != seq)
				continue;
		}

		now = monotonic_ns();
		if (now > t0) {
			uint64_t rtt_us = (now - t0) / 1000ULL;

			return rtt_us > 0 ? (uint32_t)rtt_us : 1U;
		}
		return 1U;
	}
	return 0;
}

static void write_state_file(const char *zone, uint32_t load_pct,
			     uint32_t ul_load_pct, uint32_t dl_load_pct,
			     uint32_t ach_kbps, uint32_t ul_kbps, uint32_t dl_kbps,
			     uint32_t rtt_us, uint32_t base_us, uint32_t delta_us,
			     uint32_t ul_qlen, uint32_t dl_qlen, bool seddr_ok)
{
	char line[320];
	int fd, len;

	fd = open(STATE_TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	len = snprintf(line, sizeof(line),
		       "running=1 state=%s load_pct=%u ach_kbps=%u ul_kbps=%u dl_kbps=%u "
		       "rtt_ms=%.1f base_ms=%.1f delta_ms=%.1f "
		       "ul_load_pct=%u dl_load_pct=%u ul_qlen=%u dl_qlen=%u seddr=%d\n",
		       zone, load_pct, ach_kbps, ul_kbps, dl_kbps,
		       (double)rtt_us / 1000.0,
		       (double)base_us / 1000.0,
		       (double)delta_us / 1000.0,
		       ul_load_pct, dl_load_pct, ul_qlen, dl_qlen,
		       seddr_ok ? 1 : 0);
	if (len > 0) {
		ssize_t wr = write(fd, line, (size_t)len);
		(void)wr;
	}
	close(fd);
	(void)rename(STATE_TMP_PATH, STATE_OUT_PATH);
}

#ifdef ZTE_CORE_MULTICALL
int sqm_npu_autorate_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
	struct sigaction sa;
	int last_min_stamp = -1;
	struct hist_flush_state hs;

	memset(&hs, 0, sizeof(hs));
	g_stop = 0;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	if (argc >= 2 && strcmp(argv[1], "--policy-guard") == 0) {
		while (!g_stop) {
			maybe_sync_mac_policies(&last_min_stamp);
			maybe_flush_mac_history(&hs, false);
			sleep_ms_interruptible(2000);
		}
		maybe_flush_mac_history(&hs, true);
		return 0;
	}

	const char *wan_arg = argc > 1 ? argv[1] : "none";
	const char *lan_arg = argc > 2 ? argv[2] : "none";
	uint32_t base_up = argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 10) : 0;
	uint32_t base_down = argc > 4 ? (uint32_t)strtoul(argv[4], NULL, 10) : 0;
	const char *refl_arg = argc > 5 ? argv[5] : "223.5.5.5 119.29.29.29 114.114.114.114";
	uint32_t inc_ms = argc > 6 ? (uint32_t)strtoul(argv[6], NULL, 10) : 5U;
	uint32_t dec_ms = argc > 7 ? (uint32_t)strtoul(argv[7], NULL, 10) : 12U;
	uint32_t min_pct = argc > 8 ? (uint32_t)strtoul(argv[8], NULL, 10) : 35U;
	uint32_t max_pct = argc > 9 ? (uint32_t)strtoul(argv[9], NULL, 10) : 105U;
	uint32_t ds_bt_mode = argc > 10 ? (uint32_t)strtoul(argv[10], NULL, 10) : 3U;
	uint32_t ds_bt_pct = argc > 11 ? (uint32_t)strtoul(argv[11], NULL, 10) : 65U;
	uint32_t ds_bulk_pct = argc > 12 ? (uint32_t)strtoul(argv[12], NULL, 10) : 100U;
	/* argv[13], the queue 0 cap percentage, has no QDMA counterpart. */
	const char *download_backend = argc > 14 ? argv[14] : "lan-ports";
	bool switch_download = !strcmp(download_backend, "switch-cpu");
	if (strcmp(download_backend, "lan-ports") && !switch_download)
		return 1;
	if (switch_download && (base_down > 1000000U ||
	    (base_down && (base_down < 64U || !strcmp(lan_arg, "none") ||
			   !if_nametoindex(lan_arg)))))
		return 1;

	struct in_addr reflectors[MAX_REFLECTORS];
	int refl_cnt = 0, refl_idx = 0;
	struct port_set wan_ports, lan_ports;
	int icmp_fd = -1;
	bool icmp_raw = false;

	if (base_up == 0 && base_down == 0)
		return 0;

	{
		char rbuf[256], *save = NULL, *tok;

		snprintf(rbuf, sizeof(rbuf), "%s", refl_arg);
		for (tok = strtok_r(rbuf, " ,\t", &save);
		     tok && refl_cnt < MAX_REFLECTORS;
		     tok = strtok_r(NULL, " ,\t", &save)) {
			if (inet_pton(AF_INET, tok, &reflectors[refl_cnt]) == 1)
				refl_cnt++;
		}
	}
	if (refl_cnt == 0) {
		static const char * const fallback_refls[] = {
			"223.5.5.5", "119.29.29.29", "114.114.114.114"
		};

		for (size_t i = 0;
		     i < sizeof(fallback_refls) / sizeof(fallback_refls[0]) &&
		     refl_cnt < MAX_REFLECTORS; i++) {
			if (inet_pton(AF_INET, fallback_refls[i], &reflectors[refl_cnt]) == 1)
				refl_cnt++;
		}
	}
	if (refl_cnt == 0)
		return 0;

	init_port_set(&wan_ports, wan_arg, false);
	init_port_set(&lan_ports, lan_arg, switch_download);
	icmp_fd = open_icmp_socket(&icmp_raw);
	uint64_t last_sock_retry_ns = monotonic_ns();

	uint32_t min_up = (uint32_t)(((uint64_t)base_up * (uint64_t)min_pct) / 100ULL);
	uint32_t max_up = (uint32_t)(((uint64_t)base_up * (uint64_t)max_pct) / 100ULL);
	uint32_t min_down = (uint32_t)(((uint64_t)base_down * (uint64_t)min_pct) / 100ULL);
	uint32_t max_down = (uint32_t)(((uint64_t)base_down * (uint64_t)max_pct) / 100ULL);
	if (switch_download && base_down) {
		if (min_down < 64U)
			min_down = 64U;
		if (max_down > 1000000U)
			max_down = 1000000U;
		if (max_down < 64U)
			max_down = 64U;
		uint32_t initial_rate;
		if (sqm_qos_switch_rate(&initial_rate) < 0 || initial_rate != base_down) {
			close_port_set(&wan_ports);
			close_port_set(&lan_ports);
			if (icmp_fd >= 0)
				close(icmp_fd);
			return 1;
		}
	}
	uint32_t cur_up = base_up, cur_down = base_down;
	uint32_t applied_up = base_up, applied_down = base_down;
	uint32_t applied_plcr_up = base_up, applied_plcr_down = base_down;
	uint32_t refl_base_rtt_us[MAX_REFLECTORS] = { 0 };
	uint32_t consec_timeouts = 0;
	uint64_t last_idle_probe_ns = 0;
	uint16_t icmp_ident = (uint16_t)(getpid() & 0xffff);
	uint16_t icmp_seq = 1;

	uint64_t prev_ns = monotonic_ns();
	uint64_t prev_ul_b = read_port_set_tx_bytes(&wan_ports);
	uint64_t prev_dl_b = read_port_set_tx_bytes(&lan_ports);
	uint64_t last_plcr_ns = prev_ns;

	sleep_ms_interruptible(1000);

	while (!g_stop) {
		maybe_sync_mac_policies(&last_min_stamp);
		maybe_flush_mac_history(&hs, false);

		uint64_t now_ns = monotonic_ns();
		if (icmp_fd < 0 &&
		    (now_ns - last_sock_retry_ns) >= 5000000000ULL) {
			last_sock_retry_ns = now_ns;
			icmp_fd = open_icmp_socket(&icmp_raw);
		}

		uint64_t dt_ns = 1000000000ULL;
		uint64_t d_ul = 0ULL, d_dl = 0ULL;
		uint32_t ul_kbps_ach, dl_kbps_ach, ach_kbps;
		uint32_t ul_load_pct = 0, dl_load_pct = 0, load_pct = 0;
		uint32_t ul_qlen = 0, dl_qlen = 0;

		autorate_sample_counters(&wan_ports, &lan_ports,
					 &prev_ul_b, &prev_dl_b,
					 &prev_ns, now_ns, &dt_ns,
					 &d_ul, &d_dl);

		ul_kbps_ach = (uint32_t)((d_ul * 8000000ULL) / (dt_ns ? dt_ns : 1ULL));
		dl_kbps_ach = (uint32_t)((d_dl * 8000000ULL) / (dt_ns ? dt_ns : 1ULL));
		ach_kbps = ul_kbps_ach + dl_kbps_ach;

		if (applied_up > 0)
			ul_load_pct = (uint32_t)(((uint64_t)ul_kbps_ach * 100ULL) / applied_up);
		if (applied_down > 0)
			dl_load_pct = (uint32_t)(((uint64_t)dl_kbps_ach * 100ULL) / applied_down);
		load_pct = (ul_load_pct > dl_load_pct) ? ul_load_pct : dl_load_pct;

		if (load_pct < 25U && ul_qlen == 0 && dl_qlen == 0) {
			consec_timeouts = 0;
			autorate_idle_recover_step(&wan_ports, &lan_ports,
						   base_up, base_down,
						   min_up, max_up, min_down, max_down,
						   ds_bt_mode, ds_bt_pct, ds_bulk_pct,
						   &cur_up, &cur_down,
						   &applied_up, &applied_down,
						   &applied_plcr_up, &applied_plcr_down,
						   &last_plcr_ns, now_ns);

			/*
			 * Periodically anchor per-reflector unloaded baseline RTT
			 * while idle (every 20s, or immediately for uninitialized
			 * reflectors) so the first loaded burst never pins a high
			 * congested RTT as baseline.
			 */
			uint32_t idle_rtt = 0;
			if (icmp_fd >= 0 &&
			    (refl_base_rtt_us[refl_idx] == 0 ||
			     (now_ns - last_idle_probe_ns) >= 20000000000ULL)) {
				int cur_idx = refl_idx;

				refl_idx = (refl_idx + 1) % refl_cnt;
				idle_rtt = probe_icmp_rtt_us(icmp_fd, icmp_raw,
							     reflectors[cur_idx],
							     icmp_ident, icmp_seq++);
				last_idle_probe_ns = now_ns;
				if (idle_rtt > 0) {
					uint32_t b = refl_base_rtt_us[cur_idx];

					if (b == 0)
						b = idle_rtt;
					else if (idle_rtt < b)
						b = (b * 70U + idle_rtt * 30U) / 100U;
					else if ((idle_rtt - b) <= dec_ms * 1000U)
						b = (b * 990U + idle_rtt * 10U) / 1000U;
					refl_base_rtt_us[cur_idx] = b;
				}
			}

			uint32_t rep_base = 0;
			for (int ri = 0; ri < refl_cnt; ri++) {
				if (refl_base_rtt_us[ri] > 0 &&
				    (rep_base == 0 || refl_base_rtt_us[ri] < rep_base))
					rep_base = refl_base_rtt_us[ri];
			}
			write_state_file("idle", load_pct, ul_load_pct, dl_load_pct,
					 ach_kbps, applied_up, applied_down,
					 idle_rtt ? idle_rtt : rep_base, rep_base, 0,
					 ul_qlen, dl_qlen, false);
			sleep_ms_interruptible(5000);
			continue;
		}

		int cur_idx = refl_idx;
		uint32_t rtt_us = probe_icmp_rtt_us(icmp_fd, icmp_raw,
						    reflectors[cur_idx],
						    icmp_ident, icmp_seq++);
		refl_idx = (refl_idx + 1) % refl_cnt;

		const char *zone = "hold";
		uint32_t delta_us = 0;
		uint32_t cur_base = refl_base_rtt_us[cur_idx];
		bool trigger_alarm = false;
		bool alarm_from_loss = false;

		if (rtt_us > 0) {
			consec_timeouts = 0;
			if (cur_base == 0) {
				cur_base = rtt_us;
				refl_base_rtt_us[cur_idx] = cur_base;
				delta_us = 0;
			} else {
				delta_us = (rtt_us > cur_base) ? (rtt_us - cur_base) : 0;
				if (rtt_us < cur_base) {
					cur_base = (cur_base * 90U + rtt_us * 10U) / 100U;
					refl_base_rtt_us[cur_idx] = cur_base;
				} else if (delta_us <= dec_ms * 1000U) {
					/* Only drift upward when NOT in congestion alarm. */
					cur_base = (cur_base * 998U + rtt_us * 2U) / 1000U;
					refl_base_rtt_us[cur_idx] = cur_base;
				}
			}

			if (delta_us > dec_ms * 1000U)
				trigger_alarm = true;
		} else {
			/*
			 * Severe bufferbloat (>750ms) or 100% congestion drop causes
			 * ICMP probe timeout (rtt_us == 0). Require consecutive
			 * timeouts across distinct reflectors while loaded to isolate
			 * single dead reflector from genuine link congestion.
			 */
			uint32_t loss_thresh = (refl_cnt > 1) ? 2U : 1U;

			consec_timeouts++;
			if (consec_timeouts >= loss_thresh &&
			    (load_pct >= 55U || ul_qlen >= 4U || dl_qlen >= 4U)) {
				trigger_alarm = true;
				alarm_from_loss = true;
				delta_us = dec_ms * 1000U + 1000U;
			}
		}

		if (trigger_alarm) {
			bool ul_busy = (base_up > 0) &&
				       (ul_load_pct >= 55U || ul_qlen >= 4U);
			bool dl_busy = (base_down > 0) &&
				       (dl_load_pct >= 55U || dl_qlen >= 4U);

			if (!ul_busy && !dl_busy) {
				if (base_up > 0 && ul_load_pct >= dl_load_pct)
					ul_busy = true;
				if (base_down > 0 && dl_load_pct >= ul_load_pct)
					dl_busy = true;
			}

			zone = alarm_from_loss ? "alarm_loss" :
			       (ul_busy && !dl_busy) ? "alarm_ul" :
			       (!ul_busy && dl_busy) ? "alarm_dl" : "alarm";

			if (ul_busy) {
				uint32_t next_up = (uint32_t)(((uint64_t)cur_up * 85ULL) / 100ULL);
				if (next_up < min_up)
					next_up = min_up;
				int wr = write_qos_rate(&wan_ports, next_up,
							    applied_up, base_up,
							    min_up, max_up);
				if (wr >= 0) {
					cur_up = next_up;
					if (wr > 0)
						applied_up = next_up;
				}
			}
			if (dl_busy) {
				uint32_t next_down = (uint32_t)(((uint64_t)cur_down * 85ULL) / 100ULL);
				if (next_down < min_down)
					next_down = min_down;
				int wr = write_qos_rate(&lan_ports, next_down,
							    applied_down, base_down,
							    min_down, max_down);
				if (wr >= 0) {
					cur_down = next_down;
					if (wr > 0)
						applied_down = next_down;
				}
			}
		} else if (rtt_us > 0 && delta_us < inc_ms * 1000U) {
			if (base_up > 0 && ul_load_pct >= 65U) {
				uint32_t next_up = (uint32_t)(((uint64_t)cur_up * 103ULL) / 100ULL);
				zone = "safe";
				if (next_up > max_up)
					next_up = max_up;
				int wr = write_qos_rate(&wan_ports, next_up,
							    applied_up, base_up,
							    min_up, max_up);
				if (wr >= 0) {
					cur_up = next_up;
					if (wr > 0)
						applied_up = next_up;
				}
			}
			if (base_down > 0 && dl_load_pct >= 65U) {
				uint32_t next_down = (uint32_t)(((uint64_t)cur_down * 103ULL) / 100ULL);
				zone = "safe";
				if (next_down > max_down)
					next_down = max_down;
				int wr = write_qos_rate(&lan_ports, next_down,
							    applied_down, base_down,
							    min_down, max_down);
				if (wr >= 0) {
					cur_down = next_down;
					if (wr > 0)
						applied_down = next_down;
				}
			}
		}

		if ((rtt_us > 0 || trigger_alarm) &&
		    base_down > 0 && (ds_bt_mode == 1U || ds_bt_mode == 3U)) {
			uint32_t pdiff = applied_down > applied_plcr_down ?
					 (applied_down - applied_plcr_down) :
					 (applied_plcr_down - applied_down);
			if (pdiff >= (applied_plcr_down * 15U) / 100U &&
			    (now_ns - last_plcr_ns) >= 15000000000ULL) {
				sync_plcr_caps(applied_up, applied_down,
					       ds_bt_pct, ds_bulk_pct);
				applied_plcr_up = applied_up;
				applied_plcr_down = applied_down;
				last_plcr_ns = now_ns;
			}
		}

		write_state_file(zone, load_pct, ul_load_pct, dl_load_pct,
				 ach_kbps, applied_up, applied_down,
				 rtt_us, cur_base, delta_us,
				 ul_qlen, dl_qlen, false);
		sleep_ms_interruptible(1000);
	}

	maybe_flush_mac_history(&hs, true);

	if (icmp_fd >= 0)
		close(icmp_fd);
	close_port_set(&wan_ports);
	close_port_set(&lan_ports);
	unlink(STATE_OUT_PATH);
	return 0;
}
