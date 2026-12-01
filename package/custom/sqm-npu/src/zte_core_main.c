// SPDX-License-Identifier: GPL-2.0-only
#include "zte_core.h"

#include <stdio.h>
#include <string.h>

struct zc_applet {
	const char *name;
	int (*entry)(int argc, char **argv);
};

static const struct zc_applet g_applets[] = {
	{ "sqm-npu-ctl",        sqm_npu_ctl_main },
	{ "sqm-npu-autorate",   sqm_npu_autorate_main },
};

static const struct zc_applet *find_applet(const char *name)
{
	if (!name || !*name)
		return NULL;
	for (size_t i = 0; i < sizeof(g_applets) / sizeof(g_applets[0]); i++) {
		if (strcmp(g_applets[i].name, name) == 0)
			return &g_applets[i];
	}
	return NULL;
}

static void print_multicall_usage(void)
{
	fprintf(stderr, "Usage: sqm-npu <applet> [args...]\nAvailable applets:");
	for (size_t i = 0; i < sizeof(g_applets) / sizeof(g_applets[0]); i++)
		fprintf(stderr, " %s", g_applets[i].name);
	fprintf(stderr, "\n");
}

#ifndef ZTE_CORE_UNIT_TEST
int main(int argc, char **argv)
{
	const char *prog = (argc > 0 && argv[0]) ? strrchr(argv[0], '/') : NULL;

	prog = prog ? (prog + 1) : ((argc > 0 && argv[0]) ? argv[0] : "sqm-npu");
	const struct zc_applet *ap = find_applet(prog);
	if (ap)
		return ap->entry(argc, argv);

	if (strcmp(prog, "sqm-npu") == 0) {
		if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
		    strcmp(argv[1], "--help") == 0) {
			print_multicall_usage();
			return (argc >= 2) ? 0 : 2;
		}
		if (strcmp(argv[1], "--list") == 0) {
			for (size_t i = 0; i < sizeof(g_applets) / sizeof(g_applets[0]); i++)
				printf("%s\n", g_applets[i].name);
			return 0;
		}
		ap = find_applet(argv[1]);
		if (ap)
			return ap->entry(argc - 1, argv + 1);
	}

	print_multicall_usage();
	return 2;
}
#endif
