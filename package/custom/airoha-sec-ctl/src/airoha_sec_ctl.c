// SPDX-License-Identifier: GPL-2.0-only
/*
 * airoha-sec-ctl: self-test and benchmark the AN7581 EIP-93 crypto engine and
 * TRNG through the standard Linux interfaces (AF_ALG and cryptodev /dev/crypto).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <crypto/cryptodev.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/if_alg.h>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "vectors.h"

#ifndef SOL_TLS
#define SOL_TLS 282
#endif

#define EIP93_DEVICE "1fb70000.crypto"
#define KAT_LEN 1024u
#define MAX_LEN 65536u

enum mode { ECB, CBC, CTR, RFC3686 };

struct cipher {
	enum mode mode;
	unsigned bits;
	const char *name;		/* crypto API cra_name */
	const char *hw, *sw;		/* exact cra_driver_name */
	uint32_t devcrypto;		/* cryptodev cipher id, 0 if none */
	const uint8_t *key;
	unsigned keylen, ivlen;
};

static const struct cipher ciphers[] = {
	{ ECB, 128, "ecb(aes)", "ecb(aes-eip93)", "ecb(aes-generic)", CRYPTO_AES_ECB, fips197_key128, 16, 0 },
	{ ECB, 192, "ecb(aes)", "ecb(aes-eip93)", "ecb(aes-generic)", CRYPTO_AES_ECB, fips197_key192, 24, 0 },
	{ ECB, 256, "ecb(aes)", "ecb(aes-eip93)", "ecb(aes-generic)", CRYPTO_AES_ECB, fips197_key256, 32, 0 },
	{ CBC, 128, "cbc(aes)", "cbc(aes-eip93)", "cbc(aes-generic)", CRYPTO_AES_CBC, sp800_key128, 16, 16 },
	{ CBC, 192, "cbc(aes)", "cbc(aes-eip93)", "cbc(aes-generic)", CRYPTO_AES_CBC, sp800_key192, 24, 16 },
	{ CBC, 256, "cbc(aes)", "cbc(aes-eip93)", "cbc(aes-generic)", CRYPTO_AES_CBC, sp800_key256, 32, 16 },
	{ CTR, 128, "ctr(aes)", "ctr(aes-eip93)", "ctr(aes-generic)", CRYPTO_AES_CTR, sp800_key128, 16, 16 },
	{ CTR, 192, "ctr(aes)", "ctr(aes-eip93)", "ctr(aes-generic)", CRYPTO_AES_CTR, sp800_key192, 24, 16 },
	{ CTR, 256, "ctr(aes)", "ctr(aes-eip93)", "ctr(aes-generic)", CRYPTO_AES_CTR, sp800_key256, 32, 16 },
	{ RFC3686, 128, "rfc3686(ctr(aes))", "rfc3686(ctr(aes-eip93))", "rfc3686(ctr(aes-generic))", 0, rfc3686_key128, 20, 8 },
	{ RFC3686, 192, "rfc3686(ctr(aes))", "rfc3686(ctr(aes-eip93))", "rfc3686(ctr(aes-generic))", 0, rfc3686_key192, 28, 8 },
	{ RFC3686, 256, "rfc3686(ctr(aes))", "rfc3686(ctr(aes-eip93))", "rfc3686(ctr(aes-generic))", 0, rfc3686_key256, 36, 8 },
};

/* One open transform: either an AF_ALG operation socket or a cryptodev session. */
struct engine {
	int fd, tfm;
	uint32_t ses;
	bool devcrypto;
	char driver[64];
};

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static uint64_t cpu_ns(void)
{
	struct rusage ru;

	getrusage(RUSAGE_SELF, &ru);
	return ((uint64_t)ru.ru_utime.tv_sec + (uint64_t)ru.ru_stime.tv_sec) * 1000000000u +
	       ((uint64_t)ru.ru_utime.tv_usec + (uint64_t)ru.ru_stime.tv_usec) * 1000u;
}

/* Sum of EIP-93 interrupts over all CPUs, or -1 when the line is not unique. */
static long long irq_total(void)
{
	char line[1024];
	long long total = -1;
	int lines = 0;
	FILE *f = fopen("/proc/interrupts", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		size_t len = strcspn(line, "\n");
		size_t dev = strlen(EIP93_DEVICE);
		char *p, *end;

		line[len] = 0;
		if (len < dev || strcmp(line + len - dev, EIP93_DEVICE))
			continue;
		lines++;
		p = strchr(line, ':');
		if (!p)
			break;
		total = 0;
		for (p++;;) {
			long long value = strtoll(p, &end, 10);
			if (end == p)
				break;
			total += value;
			p = end;
		}
	}
	fclose(f);
	return lines == 1 ? total : -1;
}

static void engine_close(struct engine *e)
{
	if (e->devcrypto && e->fd >= 0)
		ioctl(e->fd, CIOCFSESSION, &e->ses);
	if (e->fd >= 0)
		close(e->fd);
	if (e->tfm >= 0)
		close(e->tfm);
	e->fd = e->tfm = -1;
}

static int afalg_open(struct engine *e, const char *driver, const uint8_t *key, unsigned keylen)
{
	struct sockaddr_alg sa = { .salg_family = AF_ALG, .salg_type = "skcipher" };
	int buf = 4 * MAX_LEN;

	memset(e, 0, sizeof(*e));
	e->fd = e->tfm = -1;
	snprintf((char *)sa.salg_name, sizeof(sa.salg_name), "%s", driver);
	snprintf(e->driver, sizeof(e->driver), "%s", driver);
	e->tfm = socket(AF_ALG, SOCK_SEQPACKET, 0);
	if (e->tfm < 0 || bind(e->tfm, (struct sockaddr *)&sa, sizeof(sa)) ||
	    setsockopt(e->tfm, SOL_ALG, ALG_SET_KEY, key, keylen))
		goto fail;
	e->fd = accept(e->tfm, NULL, NULL);
	if (e->fd < 0)
		goto fail;
	setsockopt(e->fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
	setsockopt(e->fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
	return 0;
fail:
	engine_close(e);
	return -1;
}

static int devcrypto_open(struct engine *e, uint32_t cipher, const uint8_t *key, unsigned keylen)
{
	struct session_op sess = { .cipher = cipher, .keylen = keylen, .key = (void *)key };
	struct session_info_op info = { 0 };

	memset(e, 0, sizeof(*e));
	e->tfm = -1;
	e->devcrypto = true;
	e->fd = open("/dev/crypto", O_RDWR | O_CLOEXEC);
	if (e->fd < 0)
		return -1;
	if (ioctl(e->fd, CIOCGSESSION, &sess)) {
		close(e->fd);
		e->fd = -1;
		return -1;
	}
	e->ses = sess.ses;
	info.ses = sess.ses;
	if (ioctl(e->fd, CIOCGSESSINFO, &info) == 0)
		snprintf(e->driver, sizeof(e->driver), "%s", info.cipher_info.cra_driver_name);
	return 0;
}

static int engine_run(struct engine *e, bool encrypt, const uint8_t *iv, unsigned ivlen,
		      const uint8_t *in, uint8_t *out, unsigned len)
{
	if (e->devcrypto) {
		uint8_t ivbuf[16] = { 0 };
		struct crypt_op op = {
			.ses = e->ses, .op = encrypt ? COP_ENCRYPT : COP_DECRYPT, .len = len,
			.src = (void *)in, .dst = out, .iv = ivlen ? ivbuf : NULL,
		};

		memcpy(ivbuf, iv, ivlen);
		return ioctl(e->fd, CIOCCRYPT, &op) ? -1 : 0;
	}

	union {
		struct cmsghdr align;
		char buf[CMSG_SPACE(sizeof(uint32_t)) + CMSG_SPACE(sizeof(struct af_alg_iv) + 16)];
	} control;
	struct iovec vec = { .iov_base = (void *)in, .iov_len = len };
	struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1, .msg_control = control.buf,
			      .msg_controllen = ivlen ? sizeof(control.buf) : CMSG_SPACE(sizeof(uint32_t)) };
	struct cmsghdr *c;
	uint32_t op = encrypt ? ALG_OP_ENCRYPT : ALG_OP_DECRYPT;
	ssize_t done;

	memset(&control, 0, sizeof(control));
	c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_ALG;
	c->cmsg_type = ALG_SET_OP;
	c->cmsg_len = CMSG_LEN(sizeof(op));
	memcpy(CMSG_DATA(c), &op, sizeof(op));
	if (ivlen) {
		struct af_alg_iv *alg_iv;

		c = CMSG_NXTHDR(&msg, c);
		c->cmsg_level = SOL_ALG;
		c->cmsg_type = ALG_SET_IV;
		c->cmsg_len = CMSG_LEN(sizeof(*alg_iv) + ivlen);
		alg_iv = (struct af_alg_iv *)CMSG_DATA(c);
		alg_iv->ivlen = ivlen;
		memcpy(alg_iv->iv, iv, ivlen);
	}
	if (sendmsg(e->fd, &msg, 0) != (ssize_t)len)
		return -1;
	for (unsigned got = 0; got < len; got += (unsigned)done) {
		done = read(e->fd, out + got, len - got);
		if (done <= 0)
			return -1;
	}
	return 0;
}

static const uint8_t *by_bits(unsigned bits, const uint8_t *a, const uint8_t *b, const uint8_t *c)
{
	return bits == 128 ? a : bits == 192 ? b : c;
}

/*
 * Build a KAT_LEN message from the published vectors. Returns how many leading
 * ciphertext bytes are published; the rest comes from the software reference.
 * KAT_LEN exceeds the driver's software-fallback cutoff (512 bytes).
 */
static unsigned kat_message(const struct cipher *c, uint8_t *pt, uint8_t *ct, const uint8_t **iv)
{
	switch (c->mode) {
	case ECB: {
		const uint8_t *ref = by_bits(c->bits, fips197_ct128, fips197_ct192, fips197_ct256);
		for (unsigned i = 0; i < KAT_LEN; i += 16) {
			memcpy(pt + i, fips197_plain, 16);
			memcpy(ct + i, ref, 16);
		}
		*iv = NULL;
		return KAT_LEN;
	}
	case CBC: {
		/* After the first group, P1 ^ IV ^ C4 restores the AES input P1 ^ IV. */
		const uint8_t *ref = by_bits(c->bits, sp800_cbc128, sp800_cbc192, sp800_cbc256);
		for (unsigned i = 0; i < KAT_LEN; i += 64) {
			memcpy(pt + i, sp800_plain, 64);
			memcpy(ct + i, ref, 64);
			for (unsigned b = 0; i && b < 16; b++)
				pt[i + b] ^= sp800_cbc_iv[b] ^ ref[48 + b];
		}
		*iv = sp800_cbc_iv;
		return KAT_LEN;
	}
	case CTR:
		for (unsigned i = 0; i < KAT_LEN; i += 64)
			memcpy(pt + i, sp800_plain, 64);
		memcpy(ct, by_bits(c->bits, sp800_ctr128, sp800_ctr192, sp800_ctr256), 64);
		*iv = sp800_ctr_iv;
		return 64;
	case RFC3686:
		for (unsigned i = 0; i < KAT_LEN; i++)
			pt[i] = (uint8_t)i;
		memcpy(pt, by_bits(c->bits, rfc3686_plain128, rfc3686_plain192, rfc3686_plain256), 32);
		memcpy(ct, by_bits(c->bits, rfc3686_ct128, rfc3686_ct192, rfc3686_ct256), 32);
		*iv = by_bits(c->bits, rfc3686_iv128, rfc3686_iv192, rfc3686_iv256);
		return 32;
	}
	return 0;
}

static bool software_reference(const struct cipher *c, const uint8_t *iv, const uint8_t *pt,
			       uint8_t *ct, unsigned published)
{
	struct engine sw;
	uint8_t out[KAT_LEN];
	long long before, after;
	bool ok;

	if (published == KAT_LEN)
		return true;
	if (afalg_open(&sw, c->sw, c->key, c->keylen)) {
		printf("KAT ref=%s bits=%u result=fail reason=bind:%s\n", c->sw, c->bits, strerror(errno));
		return false;
	}
	before = irq_total();
	ok = !engine_run(&sw, true, iv, c->ivlen, pt, out, KAT_LEN);
	after = irq_total();
	engine_close(&sw);
	ok = ok && !memcmp(out, ct, published) && before >= 0 && after == before;
	if (ok)
		memcpy(ct, out, KAT_LEN);
	else
		printf("KAT ref=%s bits=%u result=fail reason=reference irq=%lld\n", c->sw, c->bits, after - before);
	return ok;
}

static int kat_one(const struct cipher *c, bool devcrypto)
{
	uint8_t pt[KAT_LEN], ct[KAT_LEN], out[KAT_LEN];
	const uint8_t *iv = NULL;
	const char *iface = devcrypto ? "cryptodev" : "afalg";
	unsigned published = kat_message(c, pt, ct, &iv);
	struct engine hw;
	long long irq[3];
	bool enc, dec, hw_irq;

	if (devcrypto && !c->devcrypto)
		return 0;
	if (!software_reference(c, iv, pt, ct, published))
		return 1;
	if (devcrypto ? devcrypto_open(&hw, c->devcrypto, c->key, c->keylen)
		      : afalg_open(&hw, c->hw, c->key, c->keylen)) {
		printf("KAT iface=%s alg=%s bits=%u result=fail reason=open:%s\n",
		       iface, c->name, c->bits, strerror(errno));
		return 1;
	}
	irq[0] = irq_total();
	enc = !engine_run(&hw, true, iv, c->ivlen, pt, out, KAT_LEN) && !memcmp(out, ct, KAT_LEN);
	irq[1] = irq_total();
	dec = !engine_run(&hw, false, iv, c->ivlen, ct, out, KAT_LEN) && !memcmp(out, pt, KAT_LEN);
	irq[2] = irq_total();
	hw_irq = irq[0] >= 0 && irq[1] > irq[0] && irq[2] > irq[1];
	printf("KAT iface=%s alg=%s bits=%u driver=%s len=%u published=%u enc=%s dec=%s irq=%lld/%lld result=%s\n",
	       iface, c->name, c->bits, hw.driver, KAT_LEN, published, enc ? "ok" : "bad", dec ? "ok" : "bad",
	       irq[1] - irq[0], irq[2] - irq[1],
	       enc && dec && hw_irq && strstr(hw.driver, "eip93") ? "pass" : "fail");
	engine_close(&hw);
	return !(enc && dec && hw_irq && strstr(hw.driver, "eip93"));
}

/* authenc(hmac(sha256),cbc(aes)), the ESP suite, through an AF_ALG aead socket. */
#ifndef AEAD_HW
#define AEAD_HW "authenc(hmac(sha256-eip93),cbc(aes-eip93))"
#endif
#define AEAD_TAG 32u

static const char *aead_driver = AEAD_HW;

static ssize_t aead_run(bool encrypt, unsigned tag, const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen)
{
	struct sockaddr_alg sa = { .salg_family = AF_ALG, .salg_type = "aead" };
	union {
		struct cmsghdr align;
		char buf[2 * CMSG_SPACE(sizeof(uint32_t)) + CMSG_SPACE(sizeof(struct af_alg_iv) + 16)];
	} control;
	struct iovec vec = { .iov_base = (void *)in, .iov_len = inlen };
	struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1, .msg_control = control.buf,
			      .msg_controllen = sizeof(control.buf) };
	uint32_t op = encrypt ? ALG_OP_ENCRYPT : ALG_OP_DECRYPT, assoclen = sizeof(authenc_assoc);
	struct cmsghdr *c;
	struct af_alg_iv *iv;
	ssize_t done = -1;
	int tfm = socket(AF_ALG, SOCK_SEQPACKET, 0), fd = -1, saved;

	snprintf((char *)sa.salg_name, sizeof(sa.salg_name), "%s", aead_driver);
	if (tfm < 0 || bind(tfm, (struct sockaddr *)&sa, sizeof(sa)) ||
	    setsockopt(tfm, SOL_ALG, ALG_SET_KEY, authenc_key, sizeof(authenc_key)) ||
	    setsockopt(tfm, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, tag) ||
	    (fd = accept(tfm, NULL, NULL)) < 0)
		goto out;
	memset(&control, 0, sizeof(control));
	c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_ALG;
	c->cmsg_type = ALG_SET_OP;
	c->cmsg_len = CMSG_LEN(sizeof(op));
	memcpy(CMSG_DATA(c), &op, sizeof(op));
	c = CMSG_NXTHDR(&msg, c);
	c->cmsg_level = SOL_ALG;
	c->cmsg_type = ALG_SET_AEAD_ASSOCLEN;
	c->cmsg_len = CMSG_LEN(sizeof(assoclen));
	memcpy(CMSG_DATA(c), &assoclen, sizeof(assoclen));
	c = CMSG_NXTHDR(&msg, c);
	c->cmsg_level = SOL_ALG;
	c->cmsg_type = ALG_SET_IV;
	c->cmsg_len = CMSG_LEN(sizeof(*iv) + 16);
	iv = (struct af_alg_iv *)CMSG_DATA(c);
	iv->ivlen = 16;
	memcpy(iv->iv, authenc_iv, 16);
	if (sendmsg(fd, &msg, 0) != (ssize_t)inlen)
		goto out;
	done = read(fd, out, outlen);
out:
	saved = errno;
	if (fd >= 0)
		close(fd);
	if (tfm >= 0)
		close(tfm);
	errno = saved;
	return done;
}

/*
 * One AEAD vector at one tag length: encrypt and decrypt against the published
 * output, then decrypt four tampered messages (first and last tag byte, first
 * ciphertext byte, first associated-data byte). Each must fail with EBADMSG.
 * Shorter tags are the leading bytes of the HMAC, as in IPsec auth-trunc.
 */
static int aead_case(const char *label, const uint8_t *plain, size_t plen, const uint8_t *ct, unsigned tag)
{
	static const char *const where[] = { "tag0", "tagN", "ct0", "aad0" };
	const size_t alen = sizeof(authenc_assoc), clen = plen + tag;
	uint8_t in[16 + 1024 + AEAD_TAG], out[16 + 1024 + AEAD_TAG];
	char detail[160] = "";
	const size_t pos[4] = { alen + plen, alen + clen - 1, alen, 0 };
	unsigned rejected = 0;
	long long irq[3];
	bool enc, dec;

	memcpy(in, authenc_assoc, alen);
	memcpy(in + alen, plain, plen);
	irq[0] = irq_total();
	enc = aead_run(true, tag, in, alen + plen, out, alen + clen) == (ssize_t)(alen + clen) &&
	      !memcmp(out + alen, ct, clen);
	irq[1] = irq_total();
	memcpy(in + alen, ct, clen);
	dec = aead_run(false, tag, in, alen + clen, out, alen + plen) == (ssize_t)(alen + plen) &&
	      !memcmp(out + alen, plain, plen);
	irq[2] = irq_total();
	for (unsigned i = 0; i < 4; i++) {
		ssize_t ret;
		int err;

		in[pos[i]] ^= 0x01;
		memset(out, 0, sizeof(out));
		ret = aead_run(false, tag, in, alen + clen, out, alen + plen);
		err = ret < 0 ? errno : 0;
		in[pos[i]] ^= 0x01;
		if (ret < 0 && err == EBADMSG)
			rejected++;
		snprintf(detail + strlen(detail), sizeof(detail) - strlen(detail), "%s%s=%s", i ? "," : "",
			 where[i], ret < 0 && err == EBADMSG ? "rejected" : ret < 0 ? strerror(err) : "accepted");
	}
	if (strstr(aead_driver, "eip93")) {
		enc = enc && irq[0] >= 0 && irq[1] > irq[0];
		dec = dec && irq[2] > irq[1];
	}
	printf("KAT iface=afalg alg=authenc(hmac(sha256),cbc(aes)) bits=128 driver=%s case=%s len=%zu tag=%u "
	       "enc=%s dec=%s forged=%s irq=%lld/%lld result=%s\n", aead_driver, label, plen, tag,
	       enc ? "ok" : "bad", dec ? "ok" : "bad", detail, irq[1] - irq[0], irq[2] - irq[1],
	       enc && dec && rejected == 4 ? "pass" : "fail");
	return !(enc && dec && rejected == 4);
}

/* ESP uses 16-byte (auth-trunc 128) tags; also check the full 32-byte HMAC. */
static int aead_cases(void)
{
	int failed = 0;

	for (unsigned tag = 16; tag <= AEAD_TAG; tag += 16) {
		failed += aead_case("rfc3602-2", authenc_rfc_plain, sizeof(authenc_rfc_plain), authenc_rfc_ct, tag);
		failed += aead_case("1k", authenc_long_plain, sizeof(authenc_long_plain), authenc_long_ct, tag);
	}
	return failed;
}

static int cmd_selftest(int argc, char **argv)
{
	bool afalg = true, devcrypto = access("/dev/crypto", R_OK | W_OK) == 0;
	int failed = 0, run = 0;

	if (argc > 0 && !strcmp(argv[0], "aead")) {
		/* AEAD cases only, optionally against another driver (e.g. software). */
		if (argc > 1)
			aead_driver = argv[1];
		failed += aead_cases();
		printf("SELFTEST cases=4 failed=%d result=%s\n", failed, failed ? "fail" : "pass");
		return failed ? 1 : 0;
	}
	if (argc > 0) {
		afalg = !strcmp(argv[0], "afalg") || !strcmp(argv[0], "all");
		devcrypto = !strcmp(argv[0], "cryptodev") || !strcmp(argv[0], "all");
		if (!afalg && !devcrypto) {
			fprintf(stderr, "selftest: expected afalg, cryptodev or all\n");
			return 2;
		}
	}
	for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++) {
		if (afalg) {
			failed += kat_one(&ciphers[i], false);
			run++;
		}
		if (devcrypto && ciphers[i].devcrypto) {
			failed += kat_one(&ciphers[i], true);
			run++;
		}
	}
	if (afalg) {
		failed += aead_cases();
		run += 4;
	}
	printf("SELFTEST cases=%d failed=%d result=%s\n", run, failed, failed ? "fail" : "pass");
	return failed ? 1 : 0;
}

/*
 * Kernel TLS 1.2 AES-128-GCM over loopback TCP: the parent sends through
 * TLS_TX, a child receives through TLS_RX and checks every byte.
 */
static int cmd_ktls(int argc, char **argv)
{
	static const uint8_t key[16] = { 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
					 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01 };
	struct tls12_crypto_info_aes_gcm_128 info = {
		.info = { .version = TLS_1_2_VERSION, .cipher_type = TLS_CIPHER_AES_GCM_128 },
	};
	unsigned long mib = argc ? strtoul(argv[0], NULL, 0) : 64;
	size_t record = argc > 1 ? strtoul(argv[1], NULL, 0) : 16384, total = mib << 20;
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t addrlen = sizeof(addr);
	int lsn = socket(AF_INET, SOCK_STREAM, 0), tx, rx, status = 1;
	uint8_t *buf = malloc(record);
	long long irq0, irq1;
	uint64_t start, cpu;
	pid_t child;

	signal(SIGPIPE, SIG_IGN);
	if (!buf || !mib || !record || record > 16384 || lsn < 0 ||
	    bind(lsn, (struct sockaddr *)&addr, sizeof(addr)) || listen(lsn, 1) ||
	    getsockname(lsn, (struct sockaddr *)&addr, &addrlen)) {
		printf("KTLS result=fail reason=listen:%s\n", strerror(errno));
		return 1;
	}
	memcpy(info.key, key, sizeof(key));
	memcpy(info.salt, "\x01\x02\x03\x04", 4);
	memcpy(info.iv, "\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11", 8);
	tx = socket(AF_INET, SOCK_STREAM, 0);
	if (tx < 0 || connect(tx, (struct sockaddr *)&addr, sizeof(addr)) || (rx = accept(lsn, NULL, NULL)) < 0) {
		printf("KTLS result=fail reason=connect:%s\n", strerror(errno));
		return 1;
	}
	if (setsockopt(tx, SOL_TCP, TCP_ULP, "tls", 4) || setsockopt(tx, SOL_TLS, TLS_TX, &info, sizeof(info)) ||
	    setsockopt(rx, SOL_TCP, TCP_ULP, "tls", 4) || setsockopt(rx, SOL_TLS, TLS_RX, &info, sizeof(info))) {
		printf("KTLS result=fail reason=setsockopt:%s\n", strerror(errno));
		return 1;
	}
	irq0 = irq_total();
	cpu = cpu_ns();
	start = now_ns();
	child = fork();
	if (child == 0) {
		size_t got = 0;

		close(tx);
		while (got < total) {
			ssize_t n = read(rx, buf, record);

			if (n <= 0)
				_exit(2);
			for (ssize_t i = 0; i < n; i++)
				if (buf[i] != (uint8_t)((got + (size_t)i) * 13u))
					_exit(3);
			got += (size_t)n;
		}
		_exit(0);
	}
	close(rx);
	for (size_t sent = 0; child > 0 && sent < total; sent += record) {
		for (size_t i = 0; i < record; i++)
			buf[i] = (uint8_t)((sent + i) * 13u);
		if (write(tx, buf, record) != (ssize_t)record)
			break;
	}
	if (child > 0) {
		int wstatus = 0;

		waitpid(child, &wstatus, 0);
		status = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : 4;
	}
	{
		struct rusage ru;
		double wall = (double)(now_ns() - start) / 1e9;

		getrusage(RUSAGE_CHILDREN, &ru);
		cpu = cpu_ns() - cpu + ((uint64_t)ru.ru_utime.tv_sec + (uint64_t)ru.ru_stime.tv_sec) * 1000000000u +
		      ((uint64_t)ru.ru_utime.tv_usec + (uint64_t)ru.ru_stime.tv_usec) * 1000u;
		irq1 = irq_total();
		printf("KTLS cipher=aes-128-gcm record=%zu bytes=%zu MiBps=%.2f cpu=%.0f%% eip93_irq=%lld result=%s\n",
		       record, total, (double)total / wall / 1048576.0, 100.0 * (double)cpu / 1e9 / wall,
		       irq1 - irq0, status ? "fail" : "ok");
	}
	close(tx);
	close(lsn);
	free(buf);
	return status ? 1 : 0;
}

static const struct cipher *find_cipher(const char *spec)
{
	/* spec: <mode>-<bits>, e.g. cbc-128, ctr-256, ecb-192, rfc3686-128 */
	static const char *const modes[] = { "ecb", "cbc", "ctr", "rfc3686" };
	char mode[16];
	unsigned bits;

	if (sscanf(spec, "%15[a-z0-9]-%u", mode, &bits) != 2)
		return NULL;
	for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
		if (!strcmp(modes[ciphers[i].mode], mode) && ciphers[i].bits == bits)
			return &ciphers[i];
	return NULL;
}

static void bench_point(struct engine *e, const char *iface, const struct cipher *c, unsigned len,
			double seconds, uint8_t *in, uint8_t *out, const uint8_t *ref)
{
	static const uint8_t iv[16] = { 0 };
	uint64_t ops = 0, start, cpu, stop, deadline;
	long long irq0, irq1;
	bool ok;

	ok = !engine_run(e, true, iv, c->ivlen, in, out, len) && !memcmp(out, ref, len);
	irq0 = irq_total();
	cpu = cpu_ns();
	stop = start = now_ns();
	deadline = start + (uint64_t)(seconds * 1e9);
	do {
		if (engine_run(e, true, iv, c->ivlen, in, out, len)) {
			ok = false;
			break;
		}
		ops++;
	} while ((stop = now_ns()) < deadline);
	cpu = cpu_ns() - cpu;
	irq1 = irq_total();
	printf("BENCH iface=%s alg=%s bits=%u driver=%s len=%u ops=%llu MiBps=%.2f cpu=%.0f%% irq_per_op=%.2f result=%s\n",
	       iface, c->name, c->bits, e->driver, len, (unsigned long long)ops,
	       (double)ops * len / ((double)(stop - start) / 1e9) / 1048576.0,
	       100.0 * (double)cpu / (double)(stop - start),
	       ops ? (double)(irq1 - irq0) / (double)ops : 0.0, ok ? "ok" : "fail");
	fflush(stdout);
}

static int cmd_bench(int argc, char **argv)
{
	static const unsigned sizes[] = { 512, 1024, 4096, 16384, 65536 };
	static const char *const defaults[] = { "cbc-128", "ctr-128" };
	double seconds = 1.0;
	uint8_t *in = malloc(MAX_LEN), *out = malloc(MAX_LEN), *ref = malloc(MAX_LEN);
	bool devcrypto = access("/dev/crypto", R_OK | W_OK) == 0;
	int count;

	if (!in || !out || !ref)
		return 1;
	if (argc > 0 && strtod(argv[0], NULL) > 0) {
		seconds = strtod(argv[0], NULL);
		argc--;
		argv++;
	}
	count = argc ? argc : 2;
	for (unsigned i = 0; i < MAX_LEN; i++)
		in[i] = (uint8_t)(i * 7u + 1u);
	for (int n = 0; n < count; n++) {
		const struct cipher *c = find_cipher(argc ? argv[n] : defaults[n]);
		struct engine sw, hw, dev;

		if (!c) {
			fprintf(stderr, "bench: unknown cipher %s\n", argc ? argv[n] : defaults[n]);
			return 2;
		}
		if (afalg_open(&sw, c->sw, c->key, c->keylen) || afalg_open(&hw, c->hw, c->key, c->keylen)) {
			fprintf(stderr, "bench: cannot bind %s/%s: %s\n", c->sw, c->hw, strerror(errno));
			return 1;
		}
		if (!devcrypto || !c->devcrypto || devcrypto_open(&dev, c->devcrypto, c->key, c->keylen))
			dev.fd = dev.tfm = -1;
		for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
			static const uint8_t iv[16] = { 0 };

			if (engine_run(&sw, true, iv, c->ivlen, in, ref, sizes[s]))
				return 1;
			bench_point(&sw, "afalg", c, sizes[s], seconds, in, out, ref);
			bench_point(&hw, "afalg", c, sizes[s], seconds, in, out, ref);
			if (dev.fd >= 0)
				bench_point(&dev, "cryptodev", c, sizes[s], seconds, in, out, ref);
		}
		engine_close(&sw);
		engine_close(&hw);
		engine_close(&dev);
	}
	free(in);
	free(out);
	free(ref);
	return 0;
}

/* Basic statistics on raw /dev/hwrng output; not an entropy estimate. */
static int cmd_rng(int argc, char **argv)
{
	unsigned long want = argc ? strtoul(argv[0], NULL, 0) : 65536;
	unsigned long counts[256] = { 0 }, ones = 0, got = 0, repeats = 0;
	uint8_t buf[4096];
	uint32_t last = 0;
	double chi = 0;
	uint64_t start;
	int fd = open("/dev/hwrng", O_RDONLY | O_CLOEXEC);

	if (fd < 0 || want < 1024 || want % 4) {
		fprintf(stderr, "rng: %s\n", fd < 0 ? strerror(errno) : "size must be >= 1024 and a multiple of 4");
		return 1;
	}
	start = now_ns();
	while (got < want) {
		ssize_t n = read(fd, buf, want - got < sizeof(buf) ? want - got : sizeof(buf));

		if (n <= 0 || n % 4) {
			fprintf(stderr, "rng: short read after %lu bytes\n", got);
			close(fd);
			return 1;
		}
		for (ssize_t i = 0; i < n; i++) {
			counts[buf[i]]++;
			ones += (unsigned long)__builtin_popcount(buf[i]);
		}
		for (ssize_t i = 0; i < n; i += 4) {
			uint32_t word;

			memcpy(&word, buf + i, 4);
			repeats += got + (unsigned long)i > 0 && word == last;
			last = word;
		}
		got += (unsigned long)n;
	}
	close(fd);
	for (int i = 0; i < 256; i++) {
		double d = (double)counts[i] - (double)got / 256.0;
		chi += d * d / ((double)got / 256.0);
	}
	printf("RNG bytes=%lu KiBps=%.1f ones=%.5f chi2_255=%.1f repeated_words=%lu\n", got,
	       (double)got / ((double)(now_ns() - start) / 1e9) / 1024.0,
	       (double)ones / (8.0 * (double)got), chi, repeats);
	return 0;
}

static void print_file(const char *label, const char *path)
{
	char buf[256] = "";
	FILE *f = fopen(path, "r");

	if (f) {
		if (!fgets(buf, sizeof(buf), f))
			buf[0] = 0;
		fclose(f);
	}
	buf[strcspn(buf, "\n")] = 0;
	printf("%s=%s\n", label, f ? buf : "(missing)");
}

static int cmd_info(void)
{
	char link[PATH_MAX], line[256], name[128] = "", driver[128] = "";
	ssize_t n = readlink("/sys/bus/platform/devices/" EIP93_DEVICE "/driver", link, sizeof(link) - 1);
	FILE *f = fopen("/proc/crypto", "r");
	int algs = 0;

	link[n > 0 ? n : 0] = 0;
	printf("eip93_device=%s driver=%s irq_total=%lld\n", EIP93_DEVICE,
	       n > 0 ? strrchr(link, '/') + 1 : "(unbound)", irq_total());
	printf("cryptodev=%s\n", access("/dev/crypto", F_OK) ? "absent" : "present");
	print_file("rng_current", "/sys/class/misc/hw_random/rng_current");
	print_file("rng_available", "/sys/class/misc/hw_random/rng_available");
	while (f && fgets(line, sizeof(line), f)) {
		char value[128];

		if (sscanf(line, "name : %127s", value) == 1)
			snprintf(name, sizeof(name), "%s", value);
		else if (sscanf(line, "driver : %127s", value) == 1)
			snprintf(driver, sizeof(driver), "%s", value);
		else if (sscanf(line, "priority : %127s", value) == 1 && strstr(driver, "eip93")) {
			printf("alg name=%s driver=%s priority=%s\n", name, driver, value);
			algs++;
		}
	}
	if (f)
		fclose(f);
	printf("eip93_algorithms=%d\n", algs);
	return n > 0 && algs > 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "info"))
		return cmd_info();
	if (argc >= 2 && !strcmp(argv[1], "selftest"))
		return cmd_selftest(argc - 2, argv + 2);
	if (argc >= 2 && !strcmp(argv[1], "bench"))
		return cmd_bench(argc - 2, argv + 2);
	if (argc >= 2 && !strcmp(argv[1], "rng"))
		return cmd_rng(argc - 2, argv + 2);
	if (argc >= 2 && !strcmp(argv[1], "ktls"))
		return cmd_ktls(argc - 2, argv + 2);
	fprintf(stderr,
		"usage: %s info\n"
		"       %s selftest [afalg|cryptodev|all | aead [driver]]\n"
		"       %s bench [seconds] [ecb|cbc|ctr|rfc3686-<bits>...]\n"
		"       %s rng [bytes]\n"
		"       %s ktls [MiB] [record bytes]\n", argv[0], argv[0], argv[0], argv[0], argv[0]);
	return 2;
}
