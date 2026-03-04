/*
 * Size benchmark for Falcon and Falcon-MRM signatures.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2017-2019  Falcon Project
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "falcon.h"

static void *
xmalloc(size_t len)
{
	void *buf;

	if (len == 0) {
		len = 1;
	}
	buf = malloc(len);
	if (buf == NULL) {
		fprintf(stderr, "memory allocation error\n");
		exit(EXIT_FAILURE);
	}
	return buf;
}

static void
xfree(void *buf)
{
	if (buf != NULL) {
		free(buf);
	}
}

#define CC(x)   do { \
		int ccr = (x); \
		if (ccr != 0) { \
			fprintf(stderr, "ERR: %d\n", ccr); \
			exit(EXIT_FAILURE); \
		} \
	} while (0)

static void
run_size_bench(unsigned logn, unsigned long num)
{
	shake256_context rng;
	uint8_t *pk, *sk, *tmpkg, *tmpsd, *sig, *sigm, *mbits;
	uint16_t *m1;
	size_t pk_len, sk_len, tmpkg_len, tmpsd_len, sig_max, sigm_max;
	size_t m1_len, m1_bits, m1_bytes;
	size_t min_orig, max_orig, min_mrm, max_mrm;
	double sum_orig, sum_mrm;
	unsigned long u;
	size_t orig_msg_total, mrm_msg_total;

	pk_len = FALCON_PUBKEY_SIZE(logn);
	sk_len = FALCON_PRIVKEY_SIZE(logn);
	tmpkg_len = FALCON_TMPSIZE_KEYGEN(logn);
	tmpsd_len = FALCON_TMPSIZE_SIGNDYN(logn);
	sig_max = FALCON_SIG_COMPRESSED_MAXSIZE(logn);
	sigm_max = FALCON_MRM_SIG_MAXSIZE(logn);
	m1_len = FALCON_MRM_M1_COEFFS(logn);
	m1_bits = FALCON_MRM_ENCODED_BITS(logn);
	m1_bytes = (m1_bits + 7) >> 3;

	pk = xmalloc(pk_len);
	sk = xmalloc(sk_len);
	tmpkg = xmalloc(tmpkg_len);
	tmpsd = xmalloc(tmpsd_len);
	sig = xmalloc(sig_max);
	sigm = xmalloc(sigm_max);
	mbits = xmalloc(m1_bytes);
	m1 = xmalloc(m1_len * sizeof *m1);

	for (u = 0; u < m1_bytes; u ++) {
		mbits[u] = (uint8_t)(u * 13u + logn);
	}
	if ((m1_bits & 7u) != 0u) {
		unsigned rm;

		rm = (unsigned)(8u - (m1_bits & 7u));
		mbits[m1_bytes - 1] &= (uint8_t)(0xFFu << rm);
	}

	shake256_init_prng_from_seed(&rng, "size-bench", 10);
	CC(falcon_keygen_make(&rng, logn,
		sk, sk_len, pk, pk_len, tmpkg, tmpkg_len));
	CC(falcon_mrm_encode_bits(m1, m1_len, mbits, m1_bits, logn));

	min_orig = (size_t)-1;
	max_orig = 0;
	min_mrm = (size_t)-1;
	max_mrm = 0;
	sum_orig = 0.0;
	sum_mrm = 0.0;

	for (u = 0; u < num; u ++) {
		size_t sig_len, sigm_len;

		sig_len = sig_max;
		sigm_len = sigm_max;
		CC(falcon_sign_dyn(&rng, sig, &sig_len, FALCON_SIG_COMPRESSED,
			sk, sk_len, "data", 4, tmpsd, tmpsd_len));
		CC(falcon_mrm_sign_dyn(&rng, sigm, &sigm_len,
			sk, sk_len, m1, m1_len, "data", 4, tmpsd, tmpsd_len));

		sum_orig += (double)sig_len;
		sum_mrm += (double)sigm_len;
		if (sig_len < min_orig) {
			min_orig = sig_len;
		}
		if (sig_len > max_orig) {
			max_orig = sig_len;
		}
		if (sigm_len < min_mrm) {
			min_mrm = sigm_len;
		}
		if (sigm_len > max_mrm) {
			max_mrm = sigm_len;
		}
	}

	orig_msg_total = (size_t)(sum_orig / (double)num + 0.5) + m1_bytes;
	mrm_msg_total = (size_t)(sum_mrm / (double)num + 0.5);
	printf("%4u  %7.2f [%4zu..%4zu]  %7.2f [%4zu..%4zu]  %5zu  %5zu  %+5ld\n",
		1u << logn,
		sum_orig / (double)num, min_orig, max_orig,
		sum_mrm / (double)num, min_mrm, max_mrm,
		orig_msg_total, mrm_msg_total,
		(long)orig_msg_total - (long)mrm_msg_total);

	xfree(pk);
	xfree(sk);
	xfree(tmpkg);
	xfree(tmpsd);
	xfree(sig);
	xfree(sigm);
	xfree(mbits);
	xfree(m1);
}

int
main(int argc, char *argv[])
{
	unsigned long n512, n1024;

	n512 = 2000;
	n1024 = 1000;
	if (argc == 2) {
		n512 = strtoul(argv[1], NULL, 10);
		n1024 = n512;
	} else if (argc == 3) {
		n512 = strtoul(argv[1], NULL, 10);
		n1024 = strtoul(argv[2], NULL, 10);
	} else if (argc > 3) {
		fprintf(stderr,
"usage: size_bench [iters] [iters1024]\n"
"  no arg: use defaults (512->2000, 1024->1000)\n"
"  one arg: use same iteration count for both\n"
"  two args: explicit counts for Falcon-512 and Falcon-1024\n");
		return EXIT_FAILURE;
	}
	if (n512 == 0 || n1024 == 0) {
		fprintf(stderr, "iteration counts must be positive\n");
		return EXIT_FAILURE;
	}

	printf("Falcon signature size benchmark (bytes)\n");
	printf("orig_sig: plain Falcon compressed signature\n");
	printf("mrm_sig : Falcon-MRM signature\n");
	printf("orig_total/mrm_total: total bytes for M2={} and maximal recoverable M1\n");
	printf("saving = orig_total - mrm_total (positive means MRM smaller)\n");
	printf("\n");
	printf("deg   orig_sig(avg[min..max])      mrm_sig(avg[min..max])   orig_total  mrm_total  saving\n");
	run_size_bench(9, n512);
	run_size_bench(10, n1024);
	return 0;
}
