// SPDX-License-Identifier: GPL-2.0-only
/*
 * Egress QoS on the Airoha QDMA through offloaded tc qdiscs.
 *
 * airoha_eth offloads a flat HTB (classes directly under the root) and ETS
 * below such a class. A class programs the trTCM meter of QDMA channel
 * minor % 4 and an ETS qdisc programs the 8-queue scheduler of the channel
 * taken from its parent minor. CPU and PPE traffic select the queue inside
 * the channel from the packet priority, which the flowtable SQM sets per
 * flow, so the hardware queue numbers are the SQM queue numbers.
 *
 * HTB on a GDM3/GDM4 port makes the driver loop that port through GDM2 as
 * an uplink, so only the PON port (GDM2) and GDM1 (the DSA conduit, whose
 * channel is the DSA user port index) are accepted.
 */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "zte_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define QOS_HTB_HANDLE		"1:"
#define SWITCH_RATE_PATH "/sys/module/airoha_sqm_switch/parameters/download_kbps"
#define QDMA_BUCKET_PATH "/sys/module/airoha_sqm_qdma/parameters/correct_channel"

static unsigned int dev_gdm_index(const char *ifname);

int sqm_qos_switch_rate(uint32_t *rate_kbps)
{
	char path[384];
	FILE *file = fopen(zc_rel_path(SWITCH_RATE_PATH, path, sizeof(path)), "r");
	unsigned int rate;
	int error;

	if (!file)
		return -errno;
	error = fscanf(file, "%u", &rate) == 1 ? 0 : -EIO;
	fclose(file);
	if (!error)
		*rate_kbps = rate;
	return error;
}

int sqm_qos_switch_download(const char *wan_port, uint32_t rate_kbps)
{
	char path[384], buffer[32], dev[16], module_conduit[16];
	unsigned int module_port;
	uint8_t channel;
	FILE *file;
	int length, written, error, descriptor;

	if (rate_kbps) {
		if (!zc_root_prefix()[0] && access(SWITCH_RATE_PATH, F_OK) != 0) {
			char *arguments[] = { "/sbin/modprobe", "airoha_sqm_switch", NULL };
			struct zc_buf output;

			zc_buf_init(&output, 128);
			error = zc_exec_capture(arguments, &output);
			zc_buf_free(&output);
			if (error)
				return -ENODEV;
		}
		if (sqm_qos_port_target(wan_port, dev, &channel) < 0)
			return -EOPNOTSUPP;
		file = fopen(zc_rel_path("/sys/module/airoha_sqm_switch/parameters/wan_port",
					path, sizeof(path)), "r");
		if (!file)
			return -errno;
		error = fscanf(file, "%u", &module_port) == 1 ? 0 : -EIO;
		fclose(file);
		if (error)
			return error;
		if (module_port != dev_gdm_index(wan_port))
			return -EOPNOTSUPP;
		file = fopen(zc_rel_path("/sys/module/airoha_sqm_switch/parameters/conduit",
					path, sizeof(path)), "r");
		if (!file)
			return -errno;
		error = fscanf(file, "%15s", module_conduit) == 1 ? 0 : -EIO;
		fclose(file);
		if (error)
			return error;
		if (strcmp(dev, module_conduit))
			return -EOPNOTSUPP;
	}
	descriptor = open(zc_rel_path(SWITCH_RATE_PATH, path, sizeof(path)),
			  O_WRONLY | O_CLOEXEC);
	if (descriptor < 0)
		return !rate_kbps && errno == ENOENT ? 0 : -errno;
	length = snprintf(buffer, sizeof(buffer), "%u\n", rate_kbps);
	written = write(descriptor, buffer, (size_t)length);
	error = written == length ? 0 : written < 0 ? -errno : -EIO;
	close(descriptor);
	return error;
}

static const char *tc_path(void)
{
	if (access("/usr/sbin/tc", X_OK) == 0)
		return "/usr/sbin/tc";
	if (access("/sbin/tc", X_OK) == 0)
		return "/sbin/tc";
	return NULL;
}

/* Run tc with stdout and stderr captured; print the output on failure. */
static int run_tc(char *const argv[], struct zc_buf *out, bool quiet)
{
	struct zc_buf local;
	struct zc_buf *b = out ? out : &local;
	int pfd[2], st = 0;
	pid_t pid;

	if (zc_root_prefix()[0])
		return 0;
	if (!out)
		zc_buf_init(&local, 256);
	if (pipe(pfd) < 0) {
		if (!out)
			zc_buf_free(&local);
		return -errno;
	}
	pid = fork();
	if (pid < 0) {
		int err = -errno;

		close(pfd[0]);
		close(pfd[1]);
		if (!out)
			zc_buf_free(&local);
		return err;
	}
	if (pid == 0) {
		close(pfd[0]);
		(void)dup2(pfd[1], STDOUT_FILENO);
		(void)dup2(pfd[1], STDERR_FILENO);
		close(pfd[1]);
		execv(argv[0], argv);
		_exit(127);
	}
	close(pfd[1]);
	for (;;) {
		char chunk[1024];
		ssize_t n = read(pfd[0], chunk, sizeof(chunk));

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		zc_buf_putn(b, chunk, (size_t)n);
	}
	close(pfd[0]);
	if (waitpid(pid, &st, 0) < 0)
		st = -1;

	int rc = (st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -EIO;

	if (rc < 0 && !quiet) {
		fprintf(stderr, "sqm-npu-ctl: tc");
		for (int i = 1; argv[i]; i++)
			fprintf(stderr, " %s", argv[i]);
		fprintf(stderr, ": %s", (b->data && b->len) ? b->data : "failed\n");
		if (!b->len || b->data[b->len - 1] != '\n')
			fputc('\n', stderr);
	}
	if (!out)
		zc_buf_free(&local);
	return rc;
}

static bool sysfs_read(const char *ifname, const char *leaf, void *buf,
		       size_t len, ssize_t *got)
{
	char p[256], rel[384];
	int fd;
	ssize_t n;

	snprintf(p, sizeof(p), "/sys/class/net/%s/%s", ifname, leaf);
	fd = open(zc_rel_path(p, rel, sizeof(rel)), O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	n = read(fd, buf, len);
	close(fd);
	if (n < 0)
		return false;
	*got = n;
	return true;
}

static bool dev_driver_is_airoha(const char *ifname)
{
	char p[256], rel[384], lbuf[256];
	ssize_t n;

	snprintf(p, sizeof(p), "/sys/class/net/%s/device/driver", ifname);
	n = readlink(zc_rel_path(p, rel, sizeof(rel)), lbuf, sizeof(lbuf) - 1);
	if (n <= 0)
		return false;
	lbuf[n] = '\0';
	const char *base = strrchr(lbuf, '/');

	return strcmp(base ? base + 1 : lbuf, "airoha_eth") == 0;
}

/* GDM index from the DT reg of the eth-mac node, 0 when unknown. */
static unsigned int dev_gdm_index(const char *ifname)
{
	uint8_t reg[4];
	ssize_t n = 0;

	if (!sysfs_read(ifname, "of_node/reg", reg, sizeof(reg), &n) || n != 4)
		return 0;
	return ((unsigned int)reg[0] << 24) | ((unsigned int)reg[1] << 16) |
	       ((unsigned int)reg[2] << 8) | reg[3];
}

static int correct_qdma_bucket(const char *ifname, uint8_t channel)
{
	char model[128], buffer[16];
	FILE *file;
	int descriptor, length, written, error;

	if (zc_root_prefix()[0] || dev_gdm_index(ifname) != 1)
		return 0;
	file = fopen("/proc/device-tree/model", "r");
	if (!file)
		return -errno;
	model[0] = '\0';
	(void)fgets(model, sizeof(model), file);
	fclose(file);
	if (strcmp(model, "FiberHome HG5585F CT"))
		return 0;
	if (access(QDMA_BUCKET_PATH, F_OK) != 0) {
		char *arguments[] = { "/sbin/modprobe", "airoha_sqm_qdma", NULL };
		struct zc_buf output;

		zc_buf_init(&output, 128);
		error = zc_exec_capture(arguments, &output);
		zc_buf_free(&output);
		if (error)
			return -ENODEV;
	}
	descriptor = open(QDMA_BUCKET_PATH, O_WRONLY | O_CLOEXEC);
	if (descriptor < 0)
		return -errno;
	length = snprintf(buffer, sizeof(buffer), "%u\n", channel);
	written = write(descriptor, buffer, (size_t)length);
	error = written == length ? 0 : written < 0 ? -errno : -EIO;
	close(descriptor);
	return error;
}

static bool dev_is_pon(const char *ifname)
{
	char buf[4];
	ssize_t n = 0;

	return sysfs_read(ifname, "of_node/airoha,pon-data-path", buf,
			  sizeof(buf), &n);
}

bool sqm_qos_dev_usable(const char *ifname, char *why, size_t why_sz)
{
	unsigned int gdm;
	char p[256], rel[384];
	struct stat sb;

	if (why && why_sz)
		why[0] = '\0';
	if (!ifname || !*ifname || strlen(ifname) >= 16U ||
	    strchr(ifname, '/') || ifname[0] == '.') {
		if (why)
			snprintf(why, why_sz, "invalid interface name");
		return false;
	}
	snprintf(p, sizeof(p), "/sys/class/net/%s", ifname);
	if (stat(zc_rel_path(p, rel, sizeof(rel)), &sb) != 0) {
		if (why)
			snprintf(why, why_sz, "no such interface");
		return false;
	}
	if (!dev_driver_is_airoha(ifname)) {
		if (why)
			snprintf(why, why_sz, "not an airoha_eth port");
		return false;
	}
	if (dev_is_pon(ifname) || zc_is_dsa_conduit(ifname))
		return true;
	gdm = dev_gdm_index(ifname);
	if (why)
		snprintf(why, why_sz,
			 gdm == 3U || gdm == 4U ?
			 "HTB offload would turn GDM%u into an uplink" :
			 "GDM%u is neither the PON port nor the DSA conduit",
			 gdm);
	return false;
}

/*
 * Map a port to the netdev and QDMA channel that meter it. The PON port
 * meters on its own channel 0 (single T-CONT); a DSA user port meters on
 * the conduit, where the CPU path and the PPE both use the DSA port index
 * modulo the channel count.
 */
int sqm_qos_port_target(const char *port, char dev_out[16], uint8_t *channel)
{
	char p[256], rel[384], lbuf[256], want[16];
	DIR *dir;
	struct dirent *de;
	ssize_t n = 0;
	unsigned int idx;
	int iflink;

	if (!port || !*port || strlen(port) >= 16U || strchr(port, '/'))
		return -EINVAL;
	if (sqm_qos_dev_usable(port, NULL, 0)) {
		if (zc_is_dsa_conduit(port))
			return -EOPNOTSUPP;
		snprintf(dev_out, 16, "%s", port);
		*channel = 0;
		return 0;
	}

	/* DSA user: of_node is the switch port, reg its index. */
	snprintf(p, sizeof(p), "/sys/class/net/%s/dsa", port);
	if (access(zc_rel_path(p, rel, sizeof(rel)), F_OK) == 0)
		return -EOPNOTSUPP;
	idx = dev_gdm_index(port);
	if (!sysfs_read(port, "iflink", lbuf, sizeof(lbuf) - 1, &n) || n <= 0)
		return -EOPNOTSUPP;
	lbuf[n] = '\0';
	iflink = atoi(lbuf);
	snprintf(want, sizeof(want), "%d", iflink);

	dir = opendir(zc_rel_path("/sys/class/net", rel, sizeof(rel)));
	if (!dir)
		return -ENOENT;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.' || !strcmp(de->d_name, port) ||
		    strlen(de->d_name) >= 16U || !zc_is_dsa_conduit(de->d_name))
			continue;
		if (!sysfs_read(de->d_name, "ifindex", lbuf, sizeof(lbuf) - 1, &n) ||
		    n <= 0)
			continue;
		lbuf[n] = '\0';
		if (atoi(lbuf) != iflink || !sqm_qos_dev_usable(de->d_name, NULL, 0))
			continue;
		snprintf(dev_out, 16, "%s", de->d_name);
		*channel = (uint8_t)(idx % SQM_QOS_CHANNELS);
		closedir(dir);
		return 0;
	}
	closedir(dir);
	return -EOPNOTSUPP;
}

/* --- applied state, kept in tmpfs --- */

static void state_save(const struct sqm_qos_state *st)
{
	char rel[384], tmp[400];
	const char *path = zc_rel_path(SQM_QOS_STATE_PATH, rel, sizeof(rel));
	FILE *f;

	if (!st->shaper_count && !st->sched_count) {
		(void)unlink(path);
		return;
	}
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	f = fopen(tmp, "w");
	if (!f)
		return;
	for (uint32_t i = 0; i < st->shaper_count; i++) {
		const struct sqm_qos_shaper *sh = &st->shapers[i];

		fprintf(f, "shaper %s %s %u %u\n", sh->port, sh->ifname,
			(unsigned int)sh->channel, (unsigned int)sh->rate_kbps);
	}
	for (uint32_t i = 0; i < st->sched_count; i++) {
		const struct sqm_qos_sched *sc = &st->scheds[i];

		fprintf(f, "sched %s %s %u", sc->port, sc->ifname,
			(unsigned int)sc->channel);
		for (int q = 0; q < 8; q++)
			fprintf(f, " %u", (unsigned int)sc->weights[q]);
		fputc('\n', f);
	}
	if (fclose(f) == 0)
		(void)rename(tmp, path);
	else
		(void)unlink(tmp);
}

int sqm_qos_load_state(struct sqm_qos_state *st)
{
	char rel[384], line[256];
	FILE *f;

	memset(st, 0, sizeof(*st));
	f = fopen(zc_rel_path(SQM_QOS_STATE_PATH, rel, sizeof(rel)), "r");
	if (!f)
		return errno == ENOENT ? 0 : -errno;
	while (fgets(line, sizeof(line), f)) {
		char port[16], ifn[16];
		unsigned int ch, v[8];

		if (sscanf(line, "shaper %15s %15s %u %u", port, ifn, &ch, &v[0]) == 4 &&
		    ch < SQM_QOS_CHANNELS &&
		    st->shaper_count < SQM_QOS_MAX_ENTRIES) {
			struct sqm_qos_shaper *sh = &st->shapers[st->shaper_count++];

			snprintf(sh->port, sizeof(sh->port), "%s", port);
			snprintf(sh->ifname, sizeof(sh->ifname), "%s", ifn);
			sh->channel = (uint8_t)ch;
			sh->rate_kbps = v[0];
		} else if (sscanf(line, "sched %15s %15s %u %u %u %u %u %u %u %u %u",
				  port, ifn, &ch, &v[0], &v[1], &v[2], &v[3],
				  &v[4], &v[5], &v[6], &v[7]) == 11 &&
			   ch < SQM_QOS_CHANNELS &&
			   st->sched_count < SQM_QOS_MAX_ENTRIES) {
			struct sqm_qos_sched *sc = &st->scheds[st->sched_count++];

			snprintf(sc->port, sizeof(sc->port), "%s", port);
			snprintf(sc->ifname, sizeof(sc->ifname), "%s", ifn);
			sc->channel = (uint8_t)ch;
			for (int q = 0; q < 8; q++)
				sc->weights[q] = v[q];
		}
	}
	fclose(f);
	return 0;
}

static struct sqm_qos_shaper *state_find_shaper(struct sqm_qos_state *st,
						const char *ifname,
						uint8_t channel)
{
	for (uint32_t i = 0; i < st->shaper_count; i++) {
		if (!strcmp(st->shapers[i].ifname, ifname) &&
		    st->shapers[i].channel == channel)
			return &st->shapers[i];
	}
	return NULL;
}

static bool state_dev_in_use(const struct sqm_qos_state *st, const char *ifname)
{
	for (uint32_t i = 0; i < st->shaper_count; i++)
		if (!strcmp(st->shapers[i].ifname, ifname))
			return true;
	return false;
}

/* Drop the entries of one channel, or of the whole netdev when channel < 0. */
static void state_drop(struct sqm_qos_state *st, const char *ifname, int channel)
{
	uint32_t w = 0;

	for (uint32_t i = 0; i < st->shaper_count; i++)
		if (strcmp(st->shapers[i].ifname, ifname) ||
		    (channel >= 0 && st->shapers[i].channel != channel))
			st->shapers[w++] = st->shapers[i];
	st->shaper_count = w;
	w = 0;
	for (uint32_t i = 0; i < st->sched_count; i++)
		if (strcmp(st->scheds[i].ifname, ifname) ||
		    (channel >= 0 && st->scheds[i].channel != channel))
			st->scheds[w++] = st->scheds[i];
	st->sched_count = w;
}

/* --- tc programming --- */

/* Class minor for a channel: minor % 4 == channel, minor 0 is reserved. */
static unsigned int channel_minor(uint8_t channel)
{
	return channel ? channel : SQM_QOS_CHANNELS;
}

static bool root_is_offloaded_htb(const char *tc, const char *ifname)
{
	char *av[] = { (char *)tc, "qdisc", "show", "dev", (char *)ifname,
		       "root", NULL };
	struct zc_buf out;
	bool ok;

	zc_buf_init(&out, 256);
	ok = run_tc(av, &out, true) == 0 && out.data &&
	     strstr(out.data, "qdisc htb " QOS_HTB_HANDLE " ") &&
	     strstr(out.data, "offload");
	zc_buf_free(&out);
	return ok;
}

static int htb_class(const char *tc, const char *verb, const char *ifname,
		     uint8_t channel, uint32_t rate_kbps)
{
	char classid[16], rate[24], quantum[16];
	/* ~20 ms of the rate as bucket, within the trTCM 4..128 KiB range. */
	uint64_t q = ((uint64_t)rate_kbps * 125ULL) / 50ULL;

	if (q < 4096ULL)
		q = 4096ULL;
	if (q > 131072ULL)
		q = 131072ULL;
	snprintf(classid, sizeof(classid), QOS_HTB_HANDLE "%x",
		 channel_minor(channel));
	snprintf(rate, sizeof(rate), "%ukbit", (unsigned int)rate_kbps);
	snprintf(quantum, sizeof(quantum), "%llu", (unsigned long long)q);

	char *av[] = { (char *)tc, "class", (char *)verb, "dev", (char *)ifname,
		       "parent", QOS_HTB_HANDLE, "classid", classid, "htb",
		       "rate", rate, "ceil", rate, "quantum", quantum, NULL };
	return run_tc(av, NULL, false);
}

static int resolve_port(const char *port, char dev[16], uint8_t *channel)
{
	int rc = sqm_qos_port_target(port, dev, channel);

	if (rc < 0) {
		char why[96] = "";

		if (rc == -EOPNOTSUPP && port)
			(void)sqm_qos_dev_usable(port, why, sizeof(why));
		fprintf(stderr, "sqm-npu-ctl: no hardware shaper for %s%s%s\n",
			port ? port : "?", why[0] ? ": " : "", why);
	}
	return rc;
}

int sqm_qos_set_shaper(const char *port, uint32_t rate_kbps)
{
	struct sqm_qos_state st;
	struct sqm_qos_shaper *sh;
	const char *tc = tc_path();
	char dev[16];
	uint8_t ch;
	int rc;

	if (rate_kbps < 64U)
		return -EINVAL;
	rc = resolve_port(port, dev, &ch);
	if (rc < 0)
		return rc;
	if (!tc && !zc_root_prefix()[0])
		return -ENOENT;
	(void)sqm_qos_load_state(&st);

	if (!zc_root_prefix()[0] && !root_is_offloaded_htb(tc, dev)) {
		char *av[] = { (char *)tc, "qdisc", "replace", "dev", dev,
			       "root", "handle", QOS_HTB_HANDLE, "htb",
			       "offload", NULL };

		state_drop(&st, dev, -1);
		rc = run_tc(av, NULL, false);
		if (rc < 0) {
			state_save(&st);
			return rc;
		}
	}

	sh = state_find_shaper(&st, dev, ch);
	rc = htb_class(tc, sh ? "change" : "add", dev, ch, rate_kbps);
	if (rc < 0)
		return rc;
	if (!sh) {
		if (st.shaper_count >= SQM_QOS_MAX_ENTRIES)
			return -ENOSPC;
		sh = &st.shapers[st.shaper_count++];
		snprintf(sh->ifname, sizeof(sh->ifname), "%s", dev);
		sh->channel = ch;
	}
	snprintf(sh->port, sizeof(sh->port), "%s", port);
	sh->rate_kbps = rate_kbps;
	state_save(&st);
	rc = correct_qdma_bucket(dev, ch);
	if (rc < 0)
		(void)sqm_qos_clear_port(port);
	return rc;
}

int sqm_qos_set_rate(const char *port, uint32_t rate_kbps)
{
	struct sqm_qos_state st;
	struct sqm_qos_shaper *sh;
	const char *tc = tc_path();
	char dev[16];
	uint8_t ch;
	int rc;

	if (rate_kbps < 64U)
		return -EINVAL;
	rc = sqm_qos_port_target(port, dev, &ch);
	if (rc < 0)
		return rc;
	(void)sqm_qos_load_state(&st);
	sh = state_find_shaper(&st, dev, ch);
	if (!sh)
		return -ENOENT;
	if (sh->rate_kbps == rate_kbps)
		return 0;
	if (!tc && !zc_root_prefix()[0])
		return -ENOENT;
	rc = htb_class(tc, "change", dev, ch, rate_kbps);
	if (rc < 0)
		return rc;
	sh->rate_kbps = rate_kbps;
	state_save(&st);
	rc = correct_qdma_bucket(dev, ch);
	if (rc < 0)
		(void)sqm_qos_clear_port(port);
	return rc;
}

/*
 * sch_ets hands the driver per-band percentages computed from the quanta.
 * Turn the weights into whole percentages (each at least 1, sum 100) and
 * pass those as quanta so every queue keeps a non-zero WRR weight.
 */
static void weights_to_quanta(const uint32_t w[8], unsigned int quanta[8])
{
	uint64_t sum = 0;
	unsigned int pct[8], total = 0;

	for (int q = 0; q < 8; q++)
		sum += w[q] ? w[q] : 1U;
	for (int q = 0; q < 8; q++) {
		uint64_t v = ((uint64_t)(w[q] ? w[q] : 1U) * 100ULL + sum / 2U) / sum;

		pct[q] = v ? (unsigned int)v : 1U;
		total += pct[q];
	}
	while (total != 100U) {
		int big = 0;

		for (int q = 1; q < 8; q++)
			if (pct[q] > pct[big])
				big = q;
		if (total > 100U) {
			if (pct[big] <= 1U)
				break;
			pct[big]--;
			total--;
		} else {
			pct[big]++;
			total++;
		}
	}
	for (int q = 0; q < 8; q++)
		quanta[q] = pct[q] * 1500U;
}

int sqm_qos_set_sched(const char *port, const uint32_t weights[8])
{
	struct sqm_qos_state st;
	struct sqm_qos_sched *sc = NULL;
	const char *tc = tc_path();
	unsigned int quanta[8];
	char dev[16], parent[16], handle[16], qs[8][16];
	uint8_t ch;
	int rc;

	rc = sqm_qos_port_target(port, dev, &ch);
	if (rc < 0)
		return rc;
	(void)sqm_qos_load_state(&st);
	/* ETS cannot be the root on airoha_eth; it sits below the channel class. */
	if (!state_find_shaper(&st, dev, ch))
		return -ENOENT;
	if (!tc && !zc_root_prefix()[0])
		return -ENOENT;

	weights_to_quanta(weights, quanta);
	snprintf(parent, sizeof(parent), QOS_HTB_HANDLE "%x", channel_minor(ch));
	snprintf(handle, sizeof(handle), "%x:", 0x10U + ch);
	for (int q = 0; q < 8; q++)
		snprintf(qs[q], sizeof(qs[q]), "%u", quanta[q]);

	/* All bands WRR with priority p in band p: the driver's WRR8 mode. */
	char *av[] = { (char *)tc, "qdisc", "replace", "dev", dev,
		       "parent", parent, "handle", handle, "ets", "bands", "8",
		       "quanta", qs[0], qs[1], qs[2], qs[3], qs[4], qs[5], qs[6],
		       qs[7], "priomap", "0", "1", "2", "3", "4", "5", "6", "7",
		       NULL };
	rc = run_tc(av, NULL, false);
	if (rc < 0)
		return rc;

	for (uint32_t i = 0; i < st.sched_count; i++) {
		if (!strcmp(st.scheds[i].ifname, dev) && st.scheds[i].channel == ch) {
			sc = &st.scheds[i];
			break;
		}
	}
	if (!sc) {
		if (st.sched_count >= SQM_QOS_MAX_ENTRIES)
			return -ENOSPC;
		sc = &st.scheds[st.sched_count++];
		snprintf(sc->ifname, sizeof(sc->ifname), "%s", dev);
		sc->channel = ch;
	}
	snprintf(sc->port, sizeof(sc->port), "%s", port);
	memcpy(sc->weights, weights, sizeof(sc->weights));
	state_save(&st);
	return 0;
}

static int clear_root(const char *tc, const char *dev)
{
	char *av[] = { (char *)tc, "qdisc", "del", "dev", (char *)dev,
		       "root", NULL };

	if (!tc || zc_root_prefix()[0] || !root_is_offloaded_htb(tc, dev))
		return 0;
	return run_tc(av, NULL, false);
}

int sqm_qos_clear_port(const char *port)
{
	struct sqm_qos_state st;
	const char *tc = tc_path();
	char dev[16], classid[16];
	uint8_t ch;
	int rc = 0;

	if (sqm_qos_port_target(port, dev, &ch) < 0)
		return 0;
	(void)sqm_qos_load_state(&st);
	if (!state_find_shaper(&st, dev, ch))
		return 0;
	state_drop(&st, dev, ch);
	if (!state_dev_in_use(&st, dev)) {
		rc = clear_root(tc, dev);
	} else if (tc && !zc_root_prefix()[0]) {
		/* Deleting the class also removes the ETS qdisc below it. */
		snprintf(classid, sizeof(classid), QOS_HTB_HANDLE "%x",
			 channel_minor(ch));
		char *av[] = { (char *)tc, "class", "del", "dev", dev,
			       "classid", classid, NULL };
		rc = run_tc(av, NULL, false);
	}
	state_save(&st);
	return rc;
}

void sqm_qos_clear_all(void)
{
	struct sqm_qos_state st;
	const char *tc = tc_path();

	(void)sqm_qos_load_state(&st);
	for (uint32_t i = 0; i < st.shaper_count; i++) {
		bool seen = false;

		for (uint32_t j = 0; j < i; j++)
			seen = seen || !strcmp(st.shapers[j].ifname,
					       st.shapers[i].ifname);
		if (!seen)
			(void)clear_root(tc, st.shapers[i].ifname);
	}
	memset(&st, 0, sizeof(st));
	state_save(&st);
}
