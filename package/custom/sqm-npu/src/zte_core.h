/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZTE_CORE_H
#define ZTE_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#include <linux/netfilter/nf_sqm_ctl.h>

#define ZC_SQM_CTL_DEV_DEFAULT		"/dev/nf_sqm"
#define ZTE_OAF_DB_DEFAULT_PATH		"/usr/share/sqm-npu/oaf.db"
#define ZTE_CUSTOM_OAF_DEFAULT_PATH	"/etc/sqm-npu/custom_oaf.cfg"
#define ZTE_SQM_APPS_MAP_PATH		"/tmp/run/sqm-npu-apps.map"
#define ZTE_SQM_APPS_JSON_PATH		"/tmp/run/sqm-npu-apps.json"

/* Dynamic bounds-checked string/JSON builder */
struct zc_buf {
	char *data;
	size_t len;
	size_t cap;
	bool oom;
};

void zc_buf_init(struct zc_buf *b, size_t init_cap);
void zc_buf_free(struct zc_buf *b);
void zc_buf_clear(struct zc_buf *b);
void zc_buf_puts(struct zc_buf *b, const char *s);
void zc_buf_putn(struct zc_buf *b, const char *s, size_t n);
void zc_buf_json_str(struct zc_buf *b, const char *s);
void zc_buf_printf(struct zc_buf *b, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/* Integrity & timing utility helpers */
void zc_secure_zero(void *ptr, size_t len);
uint32_t zc_crc32_ieee(const uint8_t *buf, size_t len);
uint64_t zc_mono_ns(void);

/* /dev/nf_sqm device & mockable ioctl wrapper */
typedef int (*zc_sqm_ioctl_fn)(unsigned long req, void *arg);
void zc_set_sqm_ioctl_mock(zc_sqm_ioctl_fn fn);
void zc_set_root_prefix(const char *prefix);
const char *zc_root_prefix(void);
const char *zc_rel_path(const char *abs_path, char *buf, size_t buf_sz);

int zc_sqm_ctl_open(bool writable);
int zc_sqm_ctl_ioctl(int fd, unsigned long req, void *arg);
int zc_sqm_ctl_call(unsigned long req, void *arg, bool writable);
int zc_sqm_cmd(const char *cmd_text, size_t cmd_len);

/* WAN uplink ports resolved from UCI network and sysfs (wan_ports.c) */
#define ZC_WAN_MAX_PORTS		8U

struct zc_wan_ports {
	uint32_t count;
	char ifnames[ZC_WAN_MAX_PORTS][16];
};

void zc_collect_wan_phys_ports(struct zc_wan_ports *out);
bool zc_is_dsa_conduit(const char *ifname);

/*
 * Airoha QDMA egress QoS through tc (airoha_qos.c). Each QDMA channel has
 * one trTCM rate meter, set by an offloaded HTB class directly under the
 * root, and one 8-queue scheduler, set by an offloaded ETS qdisc below
 * that class. The class minor selects the channel (minor % 4).
 */
#define SQM_QOS_CHANNELS		4U
#define SQM_QOS_MAX_ENTRIES		8U
#define SQM_QOS_STATE_PATH		"/var/run/sqm-npu-qos.state"

/* Ports are user-facing netdevs (pon0, lan1..) mapped to that netdev+channel. */
struct sqm_qos_shaper {
	char     port[16];
	char     ifname[16];
	uint8_t  channel;
	uint32_t rate_kbps;
};

struct sqm_qos_sched {
	char     port[16];
	char     ifname[16];
	uint8_t  channel;
	uint32_t weights[8];
};

struct sqm_qos_state {
	uint32_t shaper_count;
	uint32_t sched_count;
	struct sqm_qos_shaper shapers[SQM_QOS_MAX_ENTRIES];
	struct sqm_qos_sched  scheds[SQM_QOS_MAX_ENTRIES];
};

int sqm_qos_load_state(struct sqm_qos_state *st);
int sqm_qos_port_target(const char *port, char dev_out[16], uint8_t *channel);
int sqm_qos_set_shaper(const char *port, uint32_t rate_kbps);
int sqm_qos_set_rate(const char *port, uint32_t rate_kbps);
int sqm_qos_set_sched(const char *port, const uint32_t weights[8]);
int sqm_qos_clear_port(const char *port);
void sqm_qos_clear_all(void);
int sqm_qos_switch_download(const char *wan_port, uint32_t rate_kbps);
int sqm_qos_switch_rate(uint32_t *rate_kbps);

/* Lightweight zero-fork UCI configuration parser */
struct zc_uci_opt {
	char *key;
	char *val;
	bool is_list;
	struct zc_uci_opt *next;
};

struct zc_uci_sec {
	char *type;
	char *name;
	struct zc_uci_opt *opts;
	struct zc_uci_sec *next;
};

struct zc_uci_doc {
	struct zc_uci_sec *secs;
};

int zc_uci_load(const char *path, struct zc_uci_doc *doc);
void zc_uci_free(struct zc_uci_doc *doc);
const struct zc_uci_sec *zc_uci_find_named(const struct zc_uci_doc *doc,
					   const char *type, const char *name);
const char *zc_uci_get(const struct zc_uci_sec *sec, const char *key,
		       const char *defval);
bool zc_uci_get_bool(const struct zc_uci_sec *sec, const char *key, bool defval);
uint32_t zc_uci_get_u32(const struct zc_uci_sec *sec, const char *key,
			uint32_t defval);

/* Subprocess helpers (zero temp files) */
int zc_exec_pipe_stdin(char *const argv[], const char *input, size_t input_len);
int zc_exec_capture(char *const argv[], struct zc_buf *out);
int zc_uci_run_batch(const char * const *cmds, size_t count);

/* OAF v2 binary DB + custom_oaf.cfg override + tmpfs Chinese app catalog */
struct zc_oaf_app_meta {
	uint16_t app_id;
	uint8_t  cat_id;
	uint8_t  is_custom;
	char     name[56];
};

struct zc_oaf_catalog {
	struct zc_oaf_app_meta *items;
	size_t count;
	size_t cap;
};

struct zc_oaf_load_stats {
	uint32_t db_domains;
	uint32_t db_sigs;
	uint32_t custom_domains;
	uint32_t custom_sigs;
	uint32_t custom_lines;
};

const char *zc_oaf_cat_name(uint8_t cat_id);
int zc_oaf_catalog_load_tmpfs(struct zc_oaf_catalog *cat);
void zc_oaf_catalog_free(struct zc_oaf_catalog *cat);
void zc_oaf_resolve_label(const struct zc_oaf_catalog *cat,
			  uint16_t app_id, uint8_t fallback_cat,
			  const char *raw_name,
			  uint8_t *cat_out, bool *custom_out,
			  char *app_out, size_t app_sz,
			  char *full_out, size_t full_sz);

int zc_oaf_build_sqm_cmds(const char *db_path, bool enable_builtin,
			  const char *custom_path, bool enable_custom,
			  struct zc_buf *cmd_out,
			  struct zc_buf *dnsmasq_out,
			  struct zc_oaf_load_stats *stats_out);

/* Low-wear UBIFS daily behavior history (.zbh sparse binary + tmpfs delta base) */
#define SQM_HIST_DIR_PATH		"/etc/sqm-npu/history"
#define SQM_HIST_LOCK_PATH		"/etc/sqm-npu/history/.zbh.lock"
#define SQM_HIST_BASE_PATH		"/var/run/sqm-npu-hist.base"
#define SQM_HIST_FLAG_PATH		"/var/run/sqm-npu-hist.flag"
#define SQM_HIST_MAX_MACS		128U
#define SQM_HIST_MAX_DAYS		366U
#define SQM_HIST_MIN_DIRTY_BYTES	65536ULL

struct sqm_hist_mac {
	uint8_t  mac[6];
	uint8_t  policy_state;
	uint8_t  is_p2p;
	uint32_t ipv4_be;
	uint32_t idle_sec;
	char     hostname[24];
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	uint64_t rx_pkts;
	uint64_t tx_pkts;
	uint64_t slot_bytes[NF_SQM_CTL_MAC_SLOTS_48];
	struct nf_sqm_ctl_mac_app apps[NF_SQM_CTL_MAC_TOP_APPS];
};

struct sqm_hist_day_sum {
	uint32_t date_ymd;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
};

struct sqm_hist_meta {
	bool     enabled;
	uint32_t flush_min;
	uint32_t retain_days;
	uint32_t today_ymd;
	uint32_t range_start_ymd;
	uint32_t range_end_ymd;
	uint32_t days_count;
	uint64_t storage_bytes;
	uint64_t last_flush_ts;
	uint32_t dates[SQM_HIST_MAX_DAYS];
	uint32_t daily_count;
	struct sqm_hist_day_sum daily[SQM_HIST_MAX_DAYS];
};

struct sqm_hist_table {
	uint32_t date_ymd;
	uint64_t updated_ts;
	uint32_t count;
	struct sqm_hist_mac entries[SQM_HIST_MAX_MACS];
};

typedef void (*sqm_hist_host_lookup_fn)(const uint8_t mac[6], char *out,
					size_t out_sz, void *ctx);

bool sqm_hist_parse_ymd(const char *s, uint32_t *ymd_out);
void sqm_hist_format_ymd(uint32_t ymd, char out[16]);
uint32_t sqm_hist_prev_ymd(uint32_t ymd);
bool sqm_hist_clock_synced(void);
uint32_t sqm_hist_today_ymd(int64_t *epoch_out);
void sqm_hist_load_uci_cfg(const struct zc_uci_doc *doc, bool *enabled_out,
			   uint32_t *flush_min_out, uint32_t *retain_days_out);
int sqm_hist_flush_live(const struct nf_sqm_ctl_mac_rec *live,
			uint32_t live_cnt, const struct zc_uci_doc *opt_doc,
			sqm_hist_host_lookup_fn lookup_fn, void *lookup_ctx,
			bool force, bool *wrote_out);
int sqm_hist_query_range(const struct nf_sqm_ctl_mac_rec *live,
			 uint32_t live_cnt, const struct zc_uci_doc *opt_doc,
			 uint32_t start_ymd, uint32_t end_ymd,
			 struct sqm_hist_table *out_tbl,
			 struct sqm_hist_meta *out_meta);
int sqm_hist_clear_range(uint32_t start_ymd, uint32_t end_ymd,
			 uint32_t *deleted_files_out,
			 uint64_t *freed_bytes_out,
			 bool *includes_today_out);
int sqm_hist_clear_today_mac(const uint8_t mac[6]);
int sqm_hist_lock_acquire(void);
void sqm_hist_lock_release(int tok);

/* Multi-call applet entry points */
void zc_sqm_append_mac_apps_cat_json(const struct zc_oaf_catalog *app_cat,
				     const struct sqm_hist_mac *mr,
				     struct zc_buf *jb);
int sqm_npu_ctl_main(int argc, char **argv);
int sqm_npu_autorate_main(int argc, char **argv);

#endif /* ZTE_CORE_H */
