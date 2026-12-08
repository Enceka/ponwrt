#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "npu_audit_abi.h"

#ifndef DEBUGFS_ROOT
#define DEBUGFS_ROOT "/sys/kernel/debug"
#endif
#ifndef AUDIT_LOCK
#define AUDIT_LOCK "/var/lock/airoha-npu-audit.lock"
#endif
#define AUX DEBUGFS_ROOT "/airoha_npu_aux/"
#define DPI DEBUGFS_ROOT "/ppe/audit_dpi_mode"
#define SNAP_END (NPU_AUDIT_OFF_RISK + sizeof(struct npu_audit_risk))

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "SHM requires little endian");

struct aux_core {
	unsigned int state, cmd, fault_mcause, fault_mepc, fault_mtval;
	bool found;
};

struct snapshot {
	unsigned char data[SNAP_END];
	struct aux_core aux[3];
	int dpi_mode;
};

static void pause_poll(void)
{
	struct timespec delay = { .tv_nsec = 10000000 };
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
}

static int transfer(int fd, void *buffer, size_t length, off_t offset, bool writing)
{
	unsigned char *bytes = buffer;
	size_t done = 0;
	while (done < length) {
		ssize_t count = writing ? pwrite(fd, bytes + done, length - done, offset + done) :
			pread(fd, bytes + done, length - done, offset + done);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (!count)
				errno = EIO;
			return -1;
		}
		done += (size_t)count;
	}
	return 0;
}

static int write_text(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t count;
	if (fd < 0)
		return -1;
	do {
		count = write(fd, text, strlen(text));
	} while (count < 0 && errno == EINTR);
	if (count >= 0 && (size_t)count != strlen(text)) {
		errno = EIO;
		count = -1;
	}
	int saved = errno;
	if (close(fd) && count >= 0)
		return -1;
	errno = saved;
	return count < 0 ? -1 : 0;
}

static int read_aux(struct aux_core cores[3])
{
	char *line = NULL;
	size_t capacity = 0;
	FILE *file = fopen(AUX "status", "r");
	memset(cores, 0, 3 * sizeof(*cores));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		unsigned int core;
		if (sscanf(line, "core=%u enabled=", &core) != 1 || core < 4 || core > 6)
			continue;
		struct aux_core *entry = &cores[core - 4];
		char *state = strstr(line, " state="), *cmd = strstr(line, " cmd=");
		char *cause = strstr(line, " fault_mcause="), *epc = strstr(line, " fault_mepc=");
		char *tval = strstr(line, " fault_mtval=");
		if (state && cmd && cause && epc && tval &&
		    sscanf(state, " state=%x", &entry->state) == 1 &&
		    sscanf(cmd, " cmd=%x", &entry->cmd) == 1 &&
		    sscanf(cause, " fault_mcause=%x", &entry->fault_mcause) == 1 &&
		    sscanf(epc, " fault_mepc=%x", &entry->fault_mepc) == 1 &&
		    sscanf(tval, " fault_mtval=%x", &entry->fault_mtval) == 1)
			entry->found = true;
	}
	int failed = ferror(file);
	free(line);
	fclose(file);
	if (failed || !cores[0].found || !cores[1].found || !cores[2].found) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static int ensure_debugfs(void)
{
	if (!access(AUX "ctrl", F_OK))
		return 0;
	if (mount("debugfs", DEBUGFS_ROOT, "debugfs", 0, NULL) && errno != EBUSY)
		return -1;
	return access(AUX "ctrl", F_OK);
}

static int stop_audit(void)
{
	struct aux_core cores[3];
	int failed = 0, saved = 0;
	if (access(AUX "ctrl", F_OK) && errno == ENOENT && access(DPI, F_OK))
		return 0;
	if (write_text(DPI, "0\n"))
		return -1;
	for (int core = 6; core >= 4; core--) {
		char command[32];
		snprintf(command, sizeof(command), "stop %d\n", core);
		if (write_text(AUX "ctrl", command)) {
			failed = -1;
			saved = errno;
		}
	}
	for (unsigned int poll = 0; poll <= 100; poll++) {
		if (read_aux(cores))
			return -1;
		bool stopped = true;
		for (unsigned int index = 0; index < 3; index++)
			if (cores[index].state == 2 || cores[index].cmd)
				stopped = false;
		if (stopped) {
			if (failed)
				errno = saved;
			return failed;
		}
		if (poll < 100)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int wait_core(int fd, unsigned int core)
{
	struct npu_audit_hdr header;
	struct npu_audit_core6_hdr core6;
	for (unsigned int poll = 0; poll <= 50; poll++) {
		if (transfer(fd, &header, sizeof(header), 0, false) ||
		    transfer(fd, &core6, sizeof(core6), NPU_AUDIT_OFF_CORE6_HDR, false))
			return -1;
		uint32_t state = core == 4 ? header.core4_state :
			core == 5 ? header.core5_state : core6.core6_state;
		uint32_t error = core == 4 ? header.core4_error :
			core == 5 ? header.core5_error : core6.core6_error;
		if (header.magic == NPU_AUDIT_MAGIC && header.version == NPU_AUDIT_ABI_VERSION &&
		    state == NPU_AUDIT_STATE_RUNNING && !error)
			return 0;
		if (poll < 50)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int number(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value)
{
	char *end;
	errno = 0;
	unsigned long parsed = strtoul(text, &end, 10);
	if (errno || !*text || *end || *text == '-' || parsed < minimum || parsed > maximum) {
		errno = EINVAL;
		return -1;
	}
	*value = (uint32_t)parsed;
	return 0;
}

static int parse_rules(const char *path, struct npu_audit_rule rules[64], uint32_t *count)
{
	FILE *file = fopen(path, "r");
	char *line = NULL;
	size_t capacity = 0;
	unsigned int line_number = 0;
	int result = -1;
	*count = 0;
	memset(rules, 0, 64 * sizeof(*rules));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		line_number++;
		char *comment = strchr(line, '#');
		if (comment)
			*comment = 0;
		char *context, *type = strtok_r(line, " \t\r\n", &context);
		if (!type)
			continue;
		char *severity = strtok_r(NULL, " \t\r\n", &context);
		char *value = strtok_r(NULL, " \t\r\n", &context);
		if (!severity || !value || strtok_r(NULL, " \t\r\n", &context) || *count == 64)
			goto invalid;
		struct npu_audit_rule *rule = &rules[*count];
		rule->enabled = 1;
		if (!strcmp(severity, "low"))
			rule->severity = 1;
		else if (!strcmp(severity, "med"))
			rule->severity = 2;
		else if (!strcmp(severity, "high"))
			rule->severity = 3;
		else if (number(severity, 1, 3, &rule->severity))
			goto invalid;
		if (!strcmp(type, "suffix") || !strcmp(type, "exact")) {
			rule->type = !strcmp(type, "suffix") ? NPU_AUDIT_RULE_DOMAIN_SUFFIX : NPU_AUDIT_RULE_DOMAIN_EXACT;
			if (rule->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
				if (!strncmp(value, "*.", 2))
					value += 2;
				else if (*value == '.')
					value++;
			}
			size_t length = strlen(value);
			if (!length || length >= sizeof(rule->domain))
				goto invalid;
			for (size_t index = 0; index < length; index++) {
				unsigned char character = (unsigned char)value[index];
				if (character < 33 || character > 126)
					goto invalid;
				rule->domain[index] = (char)tolower(character);
			}
		} else if (!strcmp(type, "ip")) {
			struct in_addr address;
			uint32_t prefix = 32;
			char *slash = strchr(value, '/');
			if (slash) {
				*slash++ = 0;
				if (number(slash, 0, 32, &prefix))
					goto invalid;
			}
			if (inet_pton(AF_INET, value, &address) != 1)
				goto invalid;
			rule->type = NPU_AUDIT_RULE_DST_IP;
			rule->mask = prefix ? UINT32_MAX << (32 - prefix) : 0;
			rule->ip = ntohl(address.s_addr) & rule->mask;
		} else if (!strcmp(type, "port")) {
			rule->type = NPU_AUDIT_RULE_DST_PORT;
			if (number(value, 1, 65535, &rule->port))
				goto invalid;
		} else {
			goto invalid;
		}
		(*count)++;
	}
	if (ferror(file))
		goto done;
	result = 0;
	goto done;
invalid:
	fprintf(stderr, "%s:%u: invalid rule (maximum 64 rules)\n", path, line_number);
	errno = EINVAL;
done:
	free(line);
	int saved = errno;
	fclose(file);
	errno = saved;
	return result;
}

static int publish_rules(int fd, struct npu_audit_rule rules[64], uint32_t count)
{
	struct npu_audit_hdr header;
	uint32_t generation, control[2];
	if (transfer(fd, &header, sizeof(header), 0, false))
		return -1;
	if (header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION) {
		errno = EPROTO;
		return -1;
	}
	if (transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, false))
		return -1;
	control[0] = (generation & 1) ? generation : generation + 1;
	control[1] = 0;
	if (transfer(fd, control, sizeof(control), NPU_AUDIT_OFF_CORE6_HDR + 16, true) ||
	    transfer(fd, rules, 64 * sizeof(*rules), NPU_AUDIT_OFF_RULES, true) ||
	    transfer(fd, &count, 4, NPU_AUDIT_OFF_CORE6_HDR + 20, true))
		return -1;
	generation = control[0] + 1;
	return transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, true);
}

static int load_rules(const char *path)
{
	struct npu_audit_rule rules[64];
	uint32_t count;
	if (parse_rules(path, rules, &count))
		return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = publish_rules(fd, rules, count), saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static int start_audit(const char *firmware, uint32_t mode, uint32_t port_scan,
		       uint32_t fanout, uint32_t flood, uint32_t samples, const char *rule_file)
{
	struct stat info;
	struct npu_audit_rule rules[64];
	uint32_t rule_count = 0;
	bool have_rules = rule_file != NULL;
	int input = -1, output = -1, shm = -1, result = -1;
	if (have_rules && parse_rules(rule_file, rules, &rule_count)) {
		if (errno != ENOENT)
			return -1;
		have_rules = false;
	}
	input = open(firmware, O_RDONLY | O_CLOEXEC);
	if (input < 0)
		return -1;
	if (fstat(input, &info))
		goto done;
	if (!S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > 0x100000) {
		errno = EINVAL;
		goto done;
	}
	if (ensure_debugfs() || stop_audit())
		goto done;
	output = open(AUX "payload", O_WRONLY | O_CLOEXEC);
	if (output < 0)
		goto cleanup;
	unsigned char buffer[4096];
	off_t total = 0;
	while (total < info.st_size) {
		size_t length = info.st_size - total > (off_t)sizeof(buffer) ? sizeof(buffer) : (size_t)(info.st_size - total);
		if (transfer(input, buffer, length, total, false) || transfer(output, buffer, length, total, true))
			goto cleanup;
		total += length;
	}
	if (close(output)) {
		output = -1;
		goto cleanup;
	}
	output = -1;
	shm = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (shm < 0 || write_text(AUX "ctrl", "run 5 84420000 1\n") || wait_core(shm, 5))
		goto cleanup;
	uint32_t thresholds[4] = { samples, port_scan, fanout, flood };
	if (transfer(shm, thresholds, sizeof(thresholds), offsetof(struct npu_audit_hdr, max_sample_pkts), true))
		goto cleanup;
	char command[64];
	snprintf(command, sizeof(command), "run 4 84420000 %x\n", (port_scan & 255) | ((fanout & 255) << 8));
	if (write_text(AUX "ctrl", command) || wait_core(shm, 4) ||
	    write_text(AUX "ctrl", "run 6 84420000 0\n") || wait_core(shm, 6) ||
	    (have_rules && publish_rules(shm, rules, rule_count)))
		goto cleanup;
	snprintf(command, sizeof(command), "%u\n", mode);
	if (write_text(DPI, command))
		goto cleanup;
	result = 0;
	goto done;
cleanup: {
	int saved = errno;
	if (stop_audit())
		perror("auditor cleanup");
	errno = saved;
}
done: {
	int saved = errno;
	if (input >= 0)
		close(input);
	if (output >= 0)
		close(output);
	if (shm >= 0)
		close(shm);
	errno = saved;
	return result;
}
}

static void json_string(const char *text, size_t length)
{
	putchar('"');
	for (size_t index = 0; index < length && text[index]; index++) {
		unsigned char character = (unsigned char)text[index];
		if (character == '"' || character == '\\')
			printf("\\%c", character);
		else if (character < 32 || character >= 127)
			printf("\\u%04x", character);
		else
			putchar(character);
	}
	putchar('"');
}

static void json_ip(const uint32_t *words, unsigned int version)
{
	uint32_t network[4];
	char text[INET6_ADDRSTRLEN];
	for (unsigned int index = 0; index < 4; index++)
		network[index] = htonl(version == 6 ? words[index] : words[0]);
	if (!inet_ntop(version == 6 ? AF_INET6 : AF_INET, network, text, sizeof(text)))
		strcpy(text, "0.0.0.0");
	json_string(text, sizeof(text));
}

static void json_v4(uint32_t address)
{
	uint32_t words[4] = { address, 0, 0, 0 };
	json_ip(words, 4);
}

static const char *l7_name(uint32_t type)
{
	static const char *const names[] = { "NONE", "TLS_SNI", "HTTP_HOST", "DNS_QUERY", "QUIC_INIT", "SAMPLE", "QUIC_SNI" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

static const char *alert_name(uint32_t type)
{
	static const char *const names[] = { "UNKNOWN", "PORT_SCAN", "HIGH_FANOUT", "FLOW_FLOOD" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

static int read_snapshot(struct snapshot *snapshot, bool full)
{
	int fd = open(AUX "shm", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = transfer(fd, snapshot->data, full ? 0x18000 : 0x140, 0, false);
	if (!result)
		result = transfer(fd, snapshot->data + NPU_AUDIT_OFF_CORE6_HDR,
			full ? SNAP_END - NPU_AUDIT_OFF_CORE6_HDR : 64, NPU_AUDIT_OFF_CORE6_HDR, false);
	int saved = errno;
	close(fd);
	errno = saved;
	if (result || read_aux(snapshot->aux))
		return -1;
	FILE *file = fopen(DPI, "r");
	if (!file)
		return -1;
	result = fscanf(file, "%d", &snapshot->dpi_mode) == 1 ? 0 : -1;
	fclose(file);
	if (result)
		errno = EIO;
	return result;
}

#define REGION(snapshot, type, offset) ((const struct type *)((snapshot)->data + (offset)))
#define FIELD(object, field) printf("\"" #field "\":%" PRIu32 ",", (object)->field)

static bool is_running(const struct snapshot *snapshot)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	return header->magic == NPU_AUDIT_MAGIC && header->version == NPU_AUDIT_ABI_VERSION &&
		header->core4_state == 2 && header->core5_state == 2 && core6->core6_state == 2 &&
		!header->core4_error && !header->core5_error && !core6->core6_error &&
		!snapshot->aux[0].fault_mcause && !snapshot->aux[1].fault_mcause && !snapshot->aux[2].fault_mcause;
}

static void print_json(const struct snapshot *snapshot, bool full, uint32_t limit)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
	const struct npu_audit_ring_meta *rings = REGION(snapshot, npu_audit_ring_meta, NPU_AUDIT_OFF_RINGS);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	printf("{\"available\":true,\"running\":%s,\"dpi_mode\":%d,\"hdr\":{", is_running(snapshot) ? "true" : "false", snapshot->dpi_mode);
	FIELD(header, magic); FIELD(header, version); FIELD(header, ctrl_flags);
	FIELD(header, max_sample_pkts); FIELD(header, port_scan_thresh); FIELD(header, fanout_thresh);
	FIELD(header, flow_flood_thresh); FIELD(header, window_ms); FIELD(header, core4_state); FIELD(header, core5_state);
	FIELD(header, core4_heartbeat); FIELD(header, core5_heartbeat); FIELD(header, core4_scans); FIELD(header, core5_polls);
	FIELD(header, core4_error); printf("\"core5_error\":%u},\"core6\":{", header->core5_error);
	printf("\"state\":%u,\"heartbeat\":%u,\"loops\":%u,\"error\":%u,", core6->core6_state, core6->core6_heartbeat, core6->core6_loops, core6->core6_error);
	FIELD(core6, rules_gen); FIELD(core6, rules_active); FIELD(core6, l7_cursor); FIELD(core6, alert_cursor);
	FIELD(core6, last_decay_ms); printf("\"rule_hits_total\":%u},\"stats\":{", core6->rule_hits_total);
	FIELD(stats, rx16_pkts); FIELD(stats, rx16_crsn_dpi); FIELD(stats, rx16_other); FIELD(stats, rx16_drops);
	FIELD(stats, dpi_clears_ok); FIELD(stats, dpi_clears_sram); FIELD(stats, dpi_clears_dram); FIELD(stats, dpi_clear_busy);
	FIELD(stats, l7_tls); FIELD(stats, l7_http); FIELD(stats, l7_dns); FIELD(stats, l7_quic); FIELD(stats, l7_other);
	FIELD(stats, rx16_q0_dma); FIELD(stats, rx16_q0_cpu); FIELD(stats, rx16_q1_dma); FIELD(stats, rx16_q1_cpu);
	FIELD(stats, foe_bound_total); FIELD(stats, foe_v4_bound); FIELD(stats, foe_v6_bound); FIELD(stats, foe_dpi_marked);
	FIELD(stats, active_clients); FIELD(stats, alerts_total); FIELD(stats, foe_tb_base);
	const uint32_t *arrays[] = { stats->gdm_rx_pkts, stats->gdm_tx_pkts, stats->gdm_rx_bytes, stats->gdm_tx_bytes };
	const char *names[] = { "gdm_rx_pkts", "gdm_tx_pkts", "gdm_rx_bytes", "gdm_tx_bytes" };
	for (unsigned int index = 0; index < 4; index++)
		printf("\"%s\":[%u,%u,%u,%u],", names[index], arrays[index][0], arrays[index][1], arrays[index][2], arrays[index][3]);
	printf("\"uptime_ms\":%u},\"rings\":{", stats->uptime_ms);
	FIELD(rings, l7_write_idx); FIELD(rings, l7_capacity); FIELD(rings, l7_overflow);
	FIELD(rings, alert_write_idx); FIELD(rings, alert_capacity); FIELD(rings, alert_overflow);
	FIELD(rings, client_count); FIELD(rings, client_capacity); FIELD(rings, rule_hit_write_idx); FIELD(rings, rule_hit_capacity);
	printf("\"rule_hit_overflow\":%u},\"aux\":[", rings->rule_hit_overflow);
	for (unsigned int index = 0; index < 3; index++) {
		const struct aux_core *core = &snapshot->aux[index];
		printf("%s{\"core\":%u,\"state\":%u,\"cmd\":%u,\"fault_mcause\":%u,\"fault_mepc\":%u,\"fault_mtval\":%u}",
		       index ? "," : "", index + 4, core->state, core->cmd, core->fault_mcause, core->fault_mepc, core->fault_mtval);
	}
	putchar(']');
	if (!full) {
		puts("}");
		return;
	}
	const struct npu_audit_risk *risk = REGION(snapshot, npu_audit_risk, NPU_AUDIT_OFF_RISK);
	const struct npu_audit_client *clients = REGION(snapshot, npu_audit_client, NPU_AUDIT_OFF_CLIENTS);
	printf(",\"clients\":[");
	bool comma = false;
	for (unsigned int index = 0; index < NPU_AUDIT_MAX_CLIENTS; index++) {
		const struct npu_audit_client *client = &clients[index];
		if (!client->ip_hbo || !client->active_flows)
			continue;
		printf("%s{\"ip\":", comma ? "," : ""); comma = true;
		json_v4(client->ip_hbo); putchar(',');
		FIELD(client, active_flows); FIELD(client, new_flows_win); FIELD(client, uniq_dports); FIELD(client, uniq_dips);
		FIELD(client, last_seen_ms); FIELD(client, alert_mask);
		printf("\"risk_score\":%u,\"port_scan_hits\":%u,\"high_fanout_hits\":%u,\"flow_flood_hits\":%u,\"watch_hits\":%u}",
		       risk->score[index], risk->port_scan[index], risk->high_fanout[index], risk->flow_flood[index], risk->watch_hits[index]);
	}
	printf("],\"events\":["); comma = false;
	const struct npu_audit_l7_event *events = REGION(snapshot, npu_audit_l7_event, NPU_AUDIT_OFF_L7_EVENTS);
	uint32_t count = rings->l7_write_idx < NPU_AUDIT_L7_CAP ? rings->l7_write_idx : NPU_AUDIT_L7_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_l7_event *event = &events[(rings->l7_write_idx - 1 - index) % NPU_AUDIT_L7_CAP];
		if (!event->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(event, seq); FIELD(event, ts_ms);
		printf("\"qdma\":%u,\"foe_hash\":%u,\"crsn\":%u,\"sport\":%u,\"proto\":", event->qdma_id, event->foe_hash, event->crsn, event->sport);
		char protocol[16];
		snprintf(protocol, sizeof(protocol), "%u", event->proto_l4);
		const char *proto = event->proto_l4 == 6 ? "TCP" : event->proto_l4 == 17 ? "UDP" :
			event->proto_l4 == 1 ? "ICMP" : event->proto_l4 == 58 ? "ICMPv6" : protocol;
		json_string(proto, strlen(proto)); printf(",\"l7\":");
		const char *name = l7_name(event->l7_type);
		json_string(name, strlen(name));
		printf(",\"sni_decrypted\":%s,\"pkt_len\":%u,\"ip_ver\":%u,\"dpi_cleared\":%s,\"src_ip\":",
		       event->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED ? "true" : "false", event->pkt_len, event->ip_ver, event->dpi_cleared ? "true" : "false");
		json_ip(event->src_ip, event->ip_ver); printf(",\"dst_ip\":"); json_ip(event->dst_ip, event->ip_ver);
		printf(",\"src_port\":%u,\"dst_port\":%u,\"host\":", event->src_port, event->dst_port);
		json_string(event->host, event->host_len < sizeof(event->host) ? event->host_len : sizeof(event->host)); putchar('}');
	}
	printf("],\"alerts\":["); comma = false;
	const struct npu_audit_alert *alerts = REGION(snapshot, npu_audit_alert, NPU_AUDIT_OFF_ALERTS);
	count = rings->alert_write_idx < NPU_AUDIT_ALERT_CAP ? rings->alert_write_idx : NPU_AUDIT_ALERT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_alert *alert = &alerts[(rings->alert_write_idx - 1 - index) % NPU_AUDIT_ALERT_CAP];
		if (!alert->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(alert, seq); FIELD(alert, ts_ms); printf("\"type\":");
		const char *name = alert_name(alert->alert_type);
		json_string(name, strlen(name)); printf(",\"client_ip\":"); json_v4(alert->client_ip);
		printf(",\"metric\":%u,\"threshold\":%u,\"sample_dst_ip\":", alert->metric_val, alert->threshold);
		json_v4(alert->sample_dst_ip);
		printf(",\"sample_dst_port\":%u,\"active_flows\":%u}", alert->sample_dst_port, alert->active_flows);
	}
	printf("],\"rule_hits\":["); comma = false;
	const struct npu_audit_rule_hit *hits = REGION(snapshot, npu_audit_rule_hit, NPU_AUDIT_OFF_RULE_HITS);
	count = rings->rule_hit_write_idx < NPU_AUDIT_RULE_HIT_CAP ? rings->rule_hit_write_idx : NPU_AUDIT_RULE_HIT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_rule_hit *hit = &hits[(rings->rule_hit_write_idx - 1 - index) % NPU_AUDIT_RULE_HIT_CAP];
		if (!hit->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(hit, seq); FIELD(hit, ts_ms); FIELD(hit, rule_idx); FIELD(hit, severity);
		printf("\"client_ip\":"); json_v4(hit->client_ip); printf(",\"event_seq\":%u,\"dst_ip\":", hit->event_seq);
		json_v4(hit->dst_ip); printf(",\"dst_port\":%u,\"host\":", hit->dst_port);
		json_string(hit->host, sizeof(hit->host)); putchar('}');
	}
	printf("],\"rules\":[");
	const struct npu_audit_rule *rules = REGION(snapshot, npu_audit_rule, NPU_AUDIT_OFF_RULES);
	for (uint32_t index = 0; index < core6->rules_active && index < NPU_AUDIT_MAX_RULES; index++) {
		const struct npu_audit_rule *rule = &rules[index];
		printf("%s{\"idx\":%u,", index ? "," : "", index);
		FIELD(rule, enabled); FIELD(rule, type); FIELD(rule, severity); FIELD(rule, port);
		printf("\"ip\":"); json_v4(rule->ip); printf(",\"mask\":"); json_v4(rule->mask); putchar(',');
		FIELD(rule, match_count); printf("\"domain\":"); json_string(rule->domain, sizeof(rule->domain)); putchar('}');
	}
	puts("]}");
}

static int show_status(bool json, bool full, uint32_t limit)
{
	if ((access(AUX "shm", F_OK) && errno == ENOENT) || (access(DPI, F_OK) && errno == ENOENT)) {
		puts("{\"available\":false,\"running\":false}");
		return 0;
	}
	struct snapshot *snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -1;
	int result = read_snapshot(snapshot, full);
	if (!result) {
		if (json || full)
			print_json(snapshot, full, limit);
		else {
			const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
			const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
			const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
			printf("NPU audit ABI %u: %s dpi_mode=%d\nCore 4: state=%u heartbeat=%u error=%u\nCore 5: state=%u heartbeat=%u error=%u\nCore 6: state=%u heartbeat=%u error=%u rules=%u hits=%u\nRX16=%u clears=%u bound=%u dpi_marked=%u clients=%u alerts=%u\n",
			       header->version, is_running(snapshot) ? "RUNNING" : "STOPPED", snapshot->dpi_mode,
			       header->core4_state, header->core4_heartbeat, header->core4_error,
			       header->core5_state, header->core5_heartbeat, header->core5_error,
			       core6->core6_state, core6->core6_heartbeat, core6->core6_error, core6->rules_active, core6->rule_hits_total,
			       stats->rx16_pkts, stats->dpi_clears_ok, stats->foe_bound_total, stats->foe_dpi_marked, stats->active_clients, stats->alerts_total);
			for (unsigned int index = 0; index < 3; index++)
				printf("Aux core %u: state=%u cmd=%u fault_mcause=0x%x fault_mepc=0x%x fault_mtval=0x%x\n", index + 4,
				       snapshot->aux[index].state, snapshot->aux[index].cmd, snapshot->aux[index].fault_mcause,
				       snapshot->aux[index].fault_mepc, snapshot->aux[index].fault_mtval);
		}
	}
	int saved = errno;
	free(snapshot);
	errno = saved;
	return result;
}

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s start [--firmware PATH] [--dpi-mode 0|1|2] [--port-scan 1..255] [--fanout 1..255] [--flow-flood N] [--max-sample-pkts 1..255] [--rules FILE]\n       %s stop | rules-load FILE | status [--json] | snapshot [--json] [--limit 0..512]\n", program, program);
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "firmware", required_argument, NULL, 'f' }, { "dpi-mode", required_argument, NULL, 'd' },
		{ "port-scan", required_argument, NULL, 'p' }, { "fanout", required_argument, NULL, 'a' },
		{ "flow-flood", required_argument, NULL, 'w' }, { "max-sample-pkts", required_argument, NULL, 'm' },
		{ "rules", required_argument, NULL, 'r' }, { "json", no_argument, NULL, 'j' },
		{ "limit", required_argument, NULL, 'l' }, { NULL, 0, NULL, 0 }
	};
	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}
	bool start = !strcmp(argv[1], "start"), status = !strcmp(argv[1], "status");
	bool snapshot = !strcmp(argv[1], "snapshot"), stop = !strcmp(argv[1], "stop");
	bool rules = !strcmp(argv[1], "rules-load"), json = false;
	const char *firmware = "/lib/firmware/airoha/npu_audit.bin", *rule_file = NULL;
	uint32_t mode = 1, port_scan = 20, fanout = 30, flood = 128, samples = 8, limit = 100;
	int option;
	optind = 2;
	while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
		if (option == 'j' && (status || snapshot))
			json = true;
		else if (option == 'l' && snapshot) {
			if (number(optarg, 0, 512, &limit)) goto invalid;
		} else if (start) {
			switch (option) {
			case 'f': firmware = optarg; break;
			case 'r': rule_file = optarg; break;
			case 'd': if (number(optarg, 0, 2, &mode)) goto invalid; break;
			case 'p': if (number(optarg, 1, 255, &port_scan)) goto invalid; break;
			case 'a': if (number(optarg, 1, 255, &fanout)) goto invalid; break;
			case 'w': if (number(optarg, 1, UINT32_MAX, &flood)) goto invalid; break;
			case 'm': if (number(optarg, 1, 255, &samples)) goto invalid; break;
			default: goto invalid;
			}
		} else goto invalid;
	}
	if (rules && optind + 1 == argc)
		rule_file = argv[optind++];
	if (optind != argc || (!start && !status && !snapshot && !stop && !rules) || (rules && !rule_file))
		goto invalid;
	int lock = -1, result;
	if (start || stop || rules) {
		lock = open(AUDIT_LOCK, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
		if (lock < 0 || flock(lock, LOCK_EX)) {
			perror("audit lock");
			if (lock >= 0) close(lock);
			return 1;
		}
	}
	if (start)
		result = start_audit(firmware, mode, port_scan, fanout, flood, samples, rule_file);
	else if (stop)
		result = stop_audit();
	else if (rules)
		result = load_rules(rule_file);
	else
		result = show_status(json, snapshot, limit);
	if (result)
		perror(argv[1]);
	else if (start || stop || rules)
		printf("%s: OK\n", argv[1]);
	if (lock >= 0)
		close(lock);
	return result ? 1 : 0;
invalid:
	usage(argv[0]);
	return 2;
}
