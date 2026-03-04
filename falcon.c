/*
 * Implementation of the external Falcon API.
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
 *
 * @author   Thomas Pornin <thomas.pornin@nccgroup.com>
 */

#include "falcon.h"
#include "inner.h"

/* see falcon.h */
void
shake256_init(shake256_context *sc)
{
	inner_shake256_init((inner_shake256_context *)sc);
}

/* see falcon.h */
void
shake256_inject(shake256_context *sc, const void *data, size_t len)
{
	inner_shake256_inject((inner_shake256_context *)sc, data, len);
}

/* see falcon.h */
void
shake256_flip(shake256_context *sc)
{
	inner_shake256_flip((inner_shake256_context *)sc);
}

/* see falcon.h */
void
shake256_extract(shake256_context *sc, void *out, size_t len)
{
	inner_shake256_extract((inner_shake256_context *)sc, out, len);
}

/* see falcon.h */
void
shake256_init_prng_from_seed(shake256_context *sc,
	const void *seed, size_t seed_len)
{
	shake256_init(sc);
	shake256_inject(sc, seed, seed_len);
	shake256_flip(sc);
}

/* see falcon.h */
int
shake256_init_prng_from_system(shake256_context *sc)
{
	uint8_t seed[48];

	if (!Zf(get_seed)(seed, sizeof seed)) {
		return FALCON_ERR_RANDOM;
	}
	shake256_init(sc);
	shake256_inject(sc, seed, sizeof seed);
	shake256_flip(sc);
	return 0;
}

static inline uint8_t *
align_u64(void *tmp)
{
	uint8_t *atmp;
	unsigned off;

	atmp = tmp;
	off = (uintptr_t)atmp & 7u;
	if (off != 0) {
		atmp += 8u - off;
	}
	return atmp;
}

static inline uint8_t *
align_u16(void *tmp)
{
	uint8_t *atmp;

	atmp = tmp;
	if (((uintptr_t)atmp & 1u) != 0) {
		atmp ++;
	}
	return atmp;
}

static inline fpr *
align_fpr(void *tmp)
{
	uint8_t *atmp;
	unsigned off;

	atmp = tmp;
	off = (uintptr_t)atmp & 7u;
	if (off != 0) {
		atmp += 8u - off;
	}
	return (fpr *)atmp;
}

#define FALCON_Q   12289u

/*
 * Internal helpers for Falcon MRM.
 */

static int
mrm_get_params(unsigned logn, size_t *lambda, size_t *gamma, size_t *k)
{
	size_t n;

	if (logn == 9) {
		*lambda = 19;
		*gamma = 15;
	} else if (logn == 10) {
		*lambda = 38;
		*gamma = 24;
	} else {
		return 0;
	}
	n = (size_t)1 << logn;
	*k = n - *lambda - *gamma;
	return 1;
}

static inline uint16_t
mrm_add_modq(uint16_t a, uint16_t b)
{
	uint32_t w;

	w = (uint32_t)a + (uint32_t)b;
	w -= FALCON_Q;
	w += FALCON_Q & -(w >> 31);
	return (uint16_t)w;
}

static inline uint16_t
mrm_sub_modq(uint16_t a, uint16_t b)
{
	uint32_t w;

	w = (uint32_t)a - (uint32_t)b;
	w += FALCON_Q & -(w >> 31);
	return (uint16_t)w;
}

static void
mrm_sample_zq(shake256_context *rng, uint16_t *x, size_t len)
{
	while (len > 0) {
		uint8_t buf[2];
		uint32_t w;

		shake256_extract(rng, buf, sizeof buf);
		w = ((uint32_t)buf[0] << 8) | (uint32_t)buf[1];
		if (w < 61445u) {
			while (w >= FALCON_Q) {
				w -= FALCON_Q;
			}
			*x ++ = (uint16_t)w;
			len --;
		}
	}
}

static void
mrm_hash_to_zq(shake256_context *sc, uint16_t *x, size_t len)
{
	while (len > 0) {
		uint8_t buf[2];
		uint32_t w;

		shake256_extract(sc, buf, sizeof buf);
		w = ((uint32_t)buf[0] << 8) | (uint32_t)buf[1];
		if (w < 61445u) {
			while (w >= FALCON_Q) {
				w -= FALCON_Q;
			}
			*x ++ = (uint16_t)w;
			len --;
		}
	}
}

static int
mrm_inject_zq14(shake256_context *sc, const uint16_t *v, size_t len)
{
	uint32_t acc;
	unsigned acc_len;

	acc = 0;
	acc_len = 0;
	while (len -- > 0) {
		uint32_t w;

		w = *v ++;
		if (w >= FALCON_Q) {
			return 0;
		}
		acc = (acc << 14) | w;
		acc_len += 14;
		while (acc_len >= 8) {
			uint8_t b;

			acc_len -= 8;
			b = (uint8_t)(acc >> acc_len);
			shake256_inject(sc, &b, 1);
			if (acc_len == 0) {
				acc = 0;
			} else {
				acc &= (1u << acc_len) - 1u;
			}
		}
	}
	if (acc_len > 0) {
		uint8_t b;

		b = (uint8_t)(acc << (8 - acc_len));
		shake256_inject(sc, &b, 1);
	}
	return 1;
}

/*
 * H1 hash function for MRM.
 *
 * Domain-separation tag: "FALCON-MRM-H1" (13 bytes), followed by a single
 * byte carrying logn for parameter separation.  The paper does not specify
 * these labels; this choice is implementation-defined.  Any implementation
 * that wishes to interoperate with this one must use the same convention.
 *
 * Input:  rho (gamma coefficients mod q), m1 (k coefficients mod q), m2
 * Output: c1 (lambda coefficients mod q)
 */
static int
mrm_hash_h1(uint16_t *c1, size_t lambda, unsigned logn,
	const uint16_t *rho, size_t gamma,
	const uint16_t *m1, size_t k,
	const void *m2, size_t m2_len)
{
	shake256_context sc;
	uint8_t dom;
	static const uint8_t tag[] = "FALCON-MRM-H1";

	dom = (uint8_t)logn;
	shake256_init(&sc);
	shake256_inject(&sc, tag, sizeof tag - 1);
	shake256_inject(&sc, &dom, 1);
	if (!mrm_inject_zq14(&sc, rho, gamma)) {
		return 0;
	}
	if (!mrm_inject_zq14(&sc, m1, k)) {
		return 0;
	}
	if (m2_len > 0) {
		shake256_inject(&sc, m2, m2_len);
	}
	shake256_flip(&sc);
	mrm_hash_to_zq(&sc, c1, lambda);
	return 1;
}

/*
 * H2 hash function for MRM.
 *
 * Domain-separation tag: "FALCON-MRM-H2" (13 bytes), followed by a single
 * byte carrying logn for parameter separation.  The paper does not specify
 * these labels; this choice is implementation-defined.  Any implementation
 * that wishes to interoperate with this one must use the same convention.
 *
 * Input:  c1 (lambda coefficients mod q)
 * Output: out (out_len coefficients mod q)
 */
static int
mrm_hash_h2(uint16_t *out, size_t out_len, unsigned logn,
	const uint16_t *c1, size_t lambda)
{
	shake256_context sc;
	uint8_t dom;
	static const uint8_t tag[] = "FALCON-MRM-H2";

	dom = (uint8_t)logn;
	shake256_init(&sc);
	shake256_inject(&sc, tag, sizeof tag - 1);
	shake256_inject(&sc, &dom, 1);
	if (!mrm_inject_zq14(&sc, c1, lambda)) {
		return 0;
	}
	shake256_flip(&sc);
	mrm_hash_to_zq(&sc, out, out_len);
	return 1;
}

static int
mrm_encode_padded_comp(uint8_t *dst, size_t dst_len,
	const int16_t *x, unsigned logn)
{
	size_t v;

	v = Zf(comp_encode)(dst, dst_len, x, logn);
	if (v == 0) {
		return 0;
	}
	if (v < dst_len) {
		memset(dst + v, 0, dst_len - v);
	}
	return 1;
}

static int
mrm_decode_padded_comp(int16_t *x, unsigned logn,
	const uint8_t *src, size_t src_len)
{
	size_t v;

	v = Zf(comp_decode)(x, logn, src, src_len);
	if (v == 0) {
		return 0;
	}
	while (v < src_len) {
		if (src[v] != 0) {
			return 0;
		}
		v ++;
	}
	return 1;
}

static inline uint8_t
mrm_get_bit(const uint8_t *src, size_t bit_index)
{
	uint8_t b;

	b = src[bit_index >> 3];
	return (uint8_t)((b >> (7 - (bit_index & 7))) & 1);
}

static inline void
mrm_set_bit(uint8_t *dst, size_t bit_index, uint8_t bit)
{
	uint8_t *d, m;

	d = dst + (bit_index >> 3);
	m = (uint8_t)(1u << (7 - (bit_index & 7)));
	if (bit) {
		*d |= m;
	} else {
		*d &= (uint8_t)~m;
	}
}

/*
 * x[] is a 192-bit little-endian integer in 64-bit limbs.
 */
static void
mrm_read_bits_u192(uint64_t *x, const uint8_t *src, size_t off, size_t len)
{
	size_t u;

	x[0] = 0;
	x[1] = 0;
	x[2] = 0;
	for (u = 0; u < len; u ++) {
		uint8_t bit;

		bit = mrm_get_bit(src, off + u);
		x[2] = (x[2] << 1) | (x[1] >> 63);
		x[1] = (x[1] << 1) | (x[0] >> 63);
		x[0] = (x[0] << 1) | bit;
	}
}

static void
mrm_write_bits_u192(uint8_t *dst, size_t off, size_t len, const uint64_t *x)
{
	size_t u;

	for (u = 0; u < len; u ++) {
		size_t k, limb;
		uint8_t bit;

		k = len - 1 - u;
		limb = k >> 6;
		bit = (uint8_t)((x[limb] >> (k & 63)) & 1u);
		mrm_set_bit(dst, off + u, bit);
	}
}

static uint32_t
mrm_u192_div_small(uint64_t *x, uint32_t d)
{
	uint64_t r;
	int i;

	r = 0;
	for (i = 2; i >= 0; i --) {
		__uint128_t z;

		z = ((__uint128_t)r << 64) | x[i];
		x[i] = (uint64_t)(z / d);
		r = (uint64_t)(z % d);
	}
	return (uint32_t)r;
}

static uint32_t
mrm_u192_muladd_small(uint64_t *x, uint32_t m, uint32_t a)
{
	__uint128_t z;
	uint64_t cc;

	z = (__uint128_t)x[0] * m + a;
	x[0] = (uint64_t)z;
	cc = (uint64_t)(z >> 64);
	z = (__uint128_t)x[1] * m + cc;
	x[1] = (uint64_t)z;
	cc = (uint64_t)(z >> 64);
	z = (__uint128_t)x[2] * m + cc;
	x[2] = (uint64_t)z;
	return (uint32_t)(z >> 64);
}

/* see falcon.h */
int
falcon_keygen_make(
	shake256_context *rng,
	unsigned logn,
	void *privkey, size_t privkey_len,
	void *pubkey, size_t pubkey_len,
	void *tmp, size_t tmp_len)
{
	int8_t *f, *g, *F;
	uint16_t *h;
	uint8_t *atmp;
	size_t n, u, v, sk_len, pk_len;
	uint8_t *sk, *pk;
	unsigned oldcw;

	/*
	 * Check parameters.
	 */
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_BADARG;
	}
	if (privkey_len < FALCON_PRIVKEY_SIZE(logn)
		|| (pubkey != NULL && pubkey_len < FALCON_PUBKEY_SIZE(logn))
		|| tmp_len < FALCON_TMPSIZE_KEYGEN(logn))
	{
		return FALCON_ERR_SIZE;
	}

	/*
	 * Prepare buffers and generate private key.
	 */
	n = (size_t)1 << logn;
	f = tmp;
	g = f + n;
	F = g + n;
	atmp = align_u64(F + n);
	oldcw = set_fpu_cw(2);
	Zf(keygen)((inner_shake256_context *)rng,
		f, g, F, NULL, NULL, logn, atmp);
	set_fpu_cw(oldcw);

	/*
	 * Encode private key.
	 */
	sk = privkey;
	sk_len = FALCON_PRIVKEY_SIZE(logn);
	sk[0] = 0x50 + logn;
	u = 1;
	v = Zf(trim_i8_encode)(sk + u, sk_len - u,
		f, logn, Zf(max_fg_bits)[logn]);
	if (v == 0) {
		return FALCON_ERR_INTERNAL;
	}
	u += v;
	v = Zf(trim_i8_encode)(sk + u, sk_len - u,
		g, logn, Zf(max_fg_bits)[logn]);
	if (v == 0) {
		return FALCON_ERR_INTERNAL;
	}
	u += v;
	v = Zf(trim_i8_encode)(sk + u, sk_len - u,
		F, logn, Zf(max_FG_bits)[logn]);
	if (v == 0) {
		return FALCON_ERR_INTERNAL;
	}
	u += v;
	if (u != sk_len) {
		return FALCON_ERR_INTERNAL;
	}

	/*
	 * Recompute public key and encode it.
	 */
	if (pubkey != NULL) {
		h = (uint16_t *)align_u16(g + n);
		atmp = (uint8_t *)(h + n);
		if (!Zf(compute_public)(h, f, g, logn, atmp)) {
			return FALCON_ERR_INTERNAL;
		}
		pk = pubkey;
		pk_len = FALCON_PUBKEY_SIZE(logn);
		pk[0] = 0x00 + logn;
		v = Zf(modq_encode)(pk + 1, pk_len - 1, h, logn);
		if (v != pk_len - 1) {
			return FALCON_ERR_INTERNAL;
		}
	}

	return 0;
}

/* see falcon.h */
int
falcon_make_public(
	void *pubkey, size_t pubkey_len,
	const void *privkey, size_t privkey_len,
	void *tmp, size_t tmp_len)
{
	uint8_t *pk, *atmp;
	const uint8_t *sk;
	unsigned logn;
	size_t u, v, n, pk_len;
	int8_t *f, *g;
	uint16_t *h;

	/*
	 * Get degree from private key header byte, and check
	 * parameters.
	 */
	if (privkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	sk = privkey;
	if ((sk[0] & 0xF0) != 0x50) {
		return FALCON_ERR_FORMAT;
	}
	logn = sk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (privkey_len != FALCON_PRIVKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (pubkey_len < FALCON_PUBKEY_SIZE(logn)
		|| tmp_len < FALCON_TMPSIZE_MAKEPUB(logn))
	{
		return FALCON_ERR_SIZE;
	}

	/*
	 * Decode private key (f and g).
	 */
	n = (size_t)1 << logn;
	f = (int8_t *)tmp;
	g = f + n;
	u = 1;
	v = Zf(trim_i8_decode)(f, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(g, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Compute public key.
	 */
	h = (uint16_t *)align_u16(g + n);
	atmp = (uint8_t *)(h + n);
	if (!Zf(compute_public)(h, f, g, logn, atmp)) {
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Encode public key.
	 */
	pk = pubkey;
	pk_len = FALCON_PUBKEY_SIZE(logn);
	pk[0] = 0x00 + logn;
	v = Zf(modq_encode)(pk + 1, pk_len - 1, h, logn);
	if (v != pk_len - 1) {
		return FALCON_ERR_INTERNAL;
	}
	return 0;
}

/* see falcon.h */
int
falcon_get_logn(void *obj, size_t len)
{
	int logn;

	if (len == 0) {
		return FALCON_ERR_FORMAT;
	}
	logn = *(uint8_t *)obj & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	return logn;
}

/* see falcon.h */
int
falcon_sign_start(shake256_context *rng,
	void *nonce,
	shake256_context *hash_data)
{
	shake256_extract(rng, nonce, 40);
	shake256_init(hash_data);
	shake256_inject(hash_data, nonce, 40);
	return 0;
}

/* see falcon.h */
int
falcon_sign_dyn_finish(shake256_context *rng,
	void *sig, size_t *sig_len, int sig_type,
	const void *privkey, size_t privkey_len,
	shake256_context *hash_data, const void *nonce,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	const uint8_t *sk;
	uint8_t *es;
	int8_t *f, *g, *F, *G;
	uint16_t *hm;
	int16_t *sv;
	uint8_t *atmp;
	size_t u, v, n, es_len;
	unsigned oldcw;
	inner_shake256_context sav_hash_data;

	/*
	 * Get degree from private key header byte, and check
	 * parameters.
	 */
	if (privkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	sk = privkey;
	if ((sk[0] & 0xF0) != 0x50) {
		return FALCON_ERR_FORMAT;
	}
	logn = sk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (privkey_len != FALCON_PRIVKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (tmp_len < FALCON_TMPSIZE_SIGNDYN(logn)) {
		return FALCON_ERR_SIZE;
	}
	es_len = *sig_len;
	if (es_len < 41) {
		return FALCON_ERR_SIZE;
	}
	switch (sig_type) {
	case FALCON_SIG_COMPRESSED:
		break;
	case FALCON_SIG_PADDED:
		if (*sig_len < FALCON_SIG_PADDED_SIZE(logn)) {
			return FALCON_ERR_SIZE;
		}
		break;
	case FALCON_SIG_CT:
		if (*sig_len < FALCON_SIG_CT_SIZE(logn)) {
			return FALCON_ERR_SIZE;
		}
		break;
	default:
		return FALCON_ERR_BADARG;
	}

	/*
	 * Decode private key elements, and complete private key.
	 */
	n = (size_t)1 << logn;
	f = (int8_t *)tmp;
	g = f + n;
	F = g + n;
	G = F + n;
	hm = (uint16_t *)(G + n);
	sv = (int16_t *)hm;
	atmp = align_u64(hm + n);
	u = 1;
	v = Zf(trim_i8_decode)(f, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(g, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(F, logn, Zf(max_FG_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	if (u != privkey_len) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(complete_private)(G, f, g, F, logn, atmp)) {
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Hash message to a point.
	 */
	shake256_flip(hash_data);
	sav_hash_data = *(inner_shake256_context *)hash_data;

	/*
	 * Compute and encode signature.
	 */
	for (;;) {
		/*
		 * Hash message to a point. We must redo it when looping
		 * (in case of a padded signature format and a failed
		 * attempt due to an oversized compressed signature), because
		 * we overwrite the hash output with the signature (in order
		 * to save some RAM).
		 */
		*(inner_shake256_context *)hash_data = sav_hash_data;
		if (sig_type == FALCON_SIG_CT) {
			Zf(hash_to_point_ct)(
				(inner_shake256_context *)hash_data,
				hm, logn, atmp);
		} else {
			Zf(hash_to_point_vartime)(
				(inner_shake256_context *)hash_data,
				hm, logn);
		}
		oldcw = set_fpu_cw(2);
		Zf(sign_dyn)(sv, (inner_shake256_context *)rng,
			f, g, F, G, hm, logn, atmp);
		set_fpu_cw(oldcw);
		es = sig;
		es_len = *sig_len;
		memcpy(es + 1, nonce, 40);
		u = 41;
		switch (sig_type) {
			size_t tu;

		case FALCON_SIG_COMPRESSED:
			es[0] = 0x30 + logn;
			v = Zf(comp_encode)(es + u, es_len - u, sv, logn);
			if (v == 0) {
				return FALCON_ERR_SIZE;
			}
			break;
		case FALCON_SIG_PADDED:
			es[0] = 0x30 + logn;
			tu = FALCON_SIG_PADDED_SIZE(logn);
			v = Zf(comp_encode)(es + u, tu - u, sv, logn);
			if (v == 0) {
				/*
				 * Signature does not fit, loop.
				 */
				continue;
			}
			if (u + v < tu) {
				memset(es + u + v, 0, tu - (u + v));
				v = tu - u;
			}
			break;
		case FALCON_SIG_CT:
			es[0] = 0x50 + logn;
			v = Zf(trim_i16_encode)(es + u, es_len - u,
				sv, logn, Zf(max_sig_bits)[logn]);
			if (v == 0) {
				return FALCON_ERR_SIZE;
			}
			break;
		}
		*sig_len = u + v;
		return 0;
	}
}

/* see falcon.h */
int
falcon_expand_privkey(void *expanded_key, size_t expanded_key_len,
	const void *privkey, size_t privkey_len,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	const uint8_t *sk;
	int8_t *f, *g, *F, *G;
	uint8_t *atmp;
	size_t u, v, n;
	fpr *expkey;
	unsigned oldcw;

	/*
	 * Get degree from private key header byte, and check
	 * parameters.
	 */
	if (privkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	sk = privkey;
	if ((sk[0] & 0xF0) != 0x50) {
		return FALCON_ERR_FORMAT;
	}
	logn = sk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (privkey_len != FALCON_PRIVKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (expanded_key_len < FALCON_EXPANDEDKEY_SIZE(logn)
		|| tmp_len < FALCON_TMPSIZE_EXPANDPRIV(logn))
	{
		return FALCON_ERR_SIZE;
	}

	/*
	 * Decode private key elements, and complete private key.
	 */
	n = (size_t)1 << logn;
	f = (int8_t *)tmp;
	g = f + n;
	F = g + n;
	G = F + n;
	atmp = align_u64(G + n);
	u = 1;
	v = Zf(trim_i8_decode)(f, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(g, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(F, logn, Zf(max_FG_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	if (u != privkey_len) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(complete_private)(G, f, g, F, logn, atmp)) {
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Expand private key.
	 */
	*(uint8_t *)expanded_key = logn;
	expkey = align_fpr((uint8_t *)expanded_key + 1);
	oldcw = set_fpu_cw(2);
	Zf(expand_privkey)(expkey, f, g, F, G, logn, atmp);
	set_fpu_cw(oldcw);
	return 0;
}

/* see falcon.h */
int
falcon_sign_tree_finish(shake256_context *rng,
	void *sig, size_t *sig_len, int sig_type,
	const void *expanded_key,
	shake256_context *hash_data, const void *nonce,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	uint8_t *es;
	const fpr *expkey;
	uint16_t *hm;
	int16_t *sv;
	uint8_t *atmp;
	size_t u, v, n, es_len;
	unsigned oldcw;
	inner_shake256_context sav_hash_data;

	/*
	 * Get degree from private key header byte, and check
	 * parameters.
	 */
	logn = *(const uint8_t *)expanded_key;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (tmp_len < FALCON_TMPSIZE_SIGNTREE(logn)) {
		return FALCON_ERR_SIZE;
	}
	es_len = *sig_len;
	if (es_len < 41) {
		return FALCON_ERR_SIZE;
	}
	expkey = (const fpr *)align_fpr((uint8_t *)expanded_key + 1);
	switch (sig_type) {
	case FALCON_SIG_COMPRESSED:
		break;
	case FALCON_SIG_PADDED:
		if (*sig_len < FALCON_SIG_PADDED_SIZE(logn)) {
			return FALCON_ERR_SIZE;
		}
		break;
	case FALCON_SIG_CT:
		if (*sig_len < FALCON_SIG_CT_SIZE(logn)) {
			return FALCON_ERR_SIZE;
		}
		break;
	default:
		return FALCON_ERR_BADARG;
	}

	n = (size_t)1 << logn;
	hm = (uint16_t *)align_u16(tmp);
	sv = (int16_t *)hm;
	atmp = align_u64(sv + n);

	/*
	 * Hash message to a point.
	 */
	shake256_flip(hash_data);
	sav_hash_data = *(inner_shake256_context *)hash_data;

	/*
	 * Compute and encode signature.
	 */
	for (;;) {
		/*
		 * Hash message to a point. We must redo it when looping
		 * (in case of a padded signature format and a failed
		 * attempt due to an oversized compressed signature), because
		 * we overwrite the hash output with the signature (in order
		 * to save some RAM).
		 */
		*(inner_shake256_context *)hash_data = sav_hash_data;
		if (sig_type == FALCON_SIG_CT) {
			Zf(hash_to_point_ct)(
				(inner_shake256_context *)hash_data,
				hm, logn, atmp);
		} else {
			Zf(hash_to_point_vartime)(
				(inner_shake256_context *)hash_data,
				hm, logn);
		}
		oldcw = set_fpu_cw(2);
		Zf(sign_tree)(sv, (inner_shake256_context *)rng,
			expkey, hm, logn, atmp);
		set_fpu_cw(oldcw);
		es = sig;
		es_len = *sig_len;
		memcpy(es + 1, nonce, 40);
		u = 41;
		switch (sig_type) {
			size_t tu;

		case FALCON_SIG_COMPRESSED:
			es[0] = 0x30 + logn;
			v = Zf(comp_encode)(es + u, es_len - u, sv, logn);
			if (v == 0) {
				return FALCON_ERR_SIZE;
			}
			break;
		case FALCON_SIG_PADDED:
			es[0] = 0x30 + logn;
			tu = FALCON_SIG_PADDED_SIZE(logn);
			v = Zf(comp_encode)(es + u, tu - u, sv, logn);
			if (v == 0) {
				/*
				 * Signature does not fit, loop.
				 */
				continue;
			}
			if (u + v < tu) {
				memset(es + u + v, 0, tu - (u + v));
				v = tu - u;
			}
			break;
		case FALCON_SIG_CT:
			es[0] = 0x50 + logn;
			v = Zf(trim_i16_encode)(es + u, es_len - u,
				sv, logn, Zf(max_sig_bits)[logn]);
			if (v == 0) {
				return FALCON_ERR_SIZE;
			}
			break;
		}
		*sig_len = u + v;
		return 0;
	}
}

/* see falcon.h */
int
falcon_sign_dyn(shake256_context *rng,
	void *sig, size_t *sig_len, int sig_type,
	const void *privkey, size_t privkey_len,
	const void *data, size_t data_len,
	void *tmp, size_t tmp_len)
{
	shake256_context hd;
	uint8_t nonce[40];
	int r;

	r = falcon_sign_start(rng, nonce, &hd);
	if (r != 0) {
		return r;
	}
	shake256_inject(&hd, data, data_len);
	return falcon_sign_dyn_finish(rng, sig, sig_len, sig_type,
		privkey, privkey_len, &hd, nonce, tmp, tmp_len);
}

/* see falcon.h */
int
falcon_sign_tree(shake256_context *rng,
	void *sig, size_t *sig_len, int sig_type,
	const void *expanded_key,
	const void *data, size_t data_len,
	void *tmp, size_t tmp_len)
{
	shake256_context hd;
	uint8_t nonce[40];
	int r;

	r = falcon_sign_start(rng, nonce, &hd);
	if (r != 0) {
		return r;
	}
	shake256_inject(&hd, data, data_len);
	return falcon_sign_tree_finish(rng, sig, sig_len, sig_type,
		expanded_key, &hd, nonce, tmp, tmp_len);
}

/* see falcon.h */
int
falcon_verify_start(shake256_context *hash_data,
	const void *sig, size_t sig_len)
{
	if (sig_len < 41) {
		return FALCON_ERR_FORMAT;
	}
	shake256_init(hash_data);
	shake256_inject(hash_data, (const uint8_t *)sig + 1, 40);
	return 0;
}

/* see falcon.h */
int
falcon_verify_finish(const void *sig, size_t sig_len, int sig_type,
	const void *pubkey, size_t pubkey_len,
	shake256_context *hash_data,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	uint8_t *atmp;
	const uint8_t *pk, *es;
	size_t u, v, n;
	uint16_t *h, *hm;
	int16_t *sv;
	int ct;

	/*
	 * Get Falcon degree from public key; verify consistency with
	 * signature value, and check parameters.
	 */
	if (sig_len < 41 || pubkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	es = sig;
	pk = pubkey;
	if ((pk[0] & 0xF0) != 0x00) {
		return FALCON_ERR_FORMAT;
	}
	logn = pk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if ((es[0] & 0x0F) != logn) {
		return FALCON_ERR_BADSIG;
	}
	ct = 0;
	switch (sig_type) {
	case 0:
		switch (es[0] & 0xF0) {
		case 0x30:
			break;
		case 0x50:
			if (sig_len != FALCON_SIG_CT_SIZE(logn)) {
				return FALCON_ERR_FORMAT;
			}
			ct = 1;
			break;
		default:
			return FALCON_ERR_BADSIG;
		}
		break;
	case FALCON_SIG_COMPRESSED:
		if ((es[0] & 0xF0) != 0x30) {
			return FALCON_ERR_FORMAT;
		}
		break;
	case FALCON_SIG_PADDED:
		if ((es[0] & 0xF0) != 0x30) {
			return FALCON_ERR_FORMAT;
		}
		if (sig_len != FALCON_SIG_PADDED_SIZE(logn)) {
			return FALCON_ERR_FORMAT;
		}
		break;
	case FALCON_SIG_CT:
		if ((es[0] & 0xF0) != 0x50) {
			return FALCON_ERR_FORMAT;
		}
		if (sig_len != FALCON_SIG_CT_SIZE(logn)) {
			return FALCON_ERR_FORMAT;
		}
		ct = 1;
		break;
	default:
		return FALCON_ERR_BADARG;
	}
	if (pubkey_len != FALCON_PUBKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (tmp_len < FALCON_TMPSIZE_VERIFY(logn)) {
		return FALCON_ERR_SIZE;
	}

	n = (size_t)1 << logn;
	h = (uint16_t *)align_u16(tmp);
	hm = h + n;
	sv = (int16_t *)(hm + n);
	atmp = (uint8_t *)(sv + n);

	/*
	 * Decode public key.
	 */
	if (Zf(modq_decode)(h, logn, pk + 1, pubkey_len - 1)
		!= pubkey_len - 1)
	{
		return FALCON_ERR_FORMAT;
	}

	/*
	 * Decode signature value.
	 */
	u = 41;
	if (ct) {
		v = Zf(trim_i16_decode)(sv, logn,
			Zf(max_sig_bits)[logn], es + u, sig_len - u);
	} else {
		v = Zf(comp_decode)(sv, logn, es + u, sig_len - u);
	}
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	if ((u + v) != sig_len) {
		/*
		 * Extra bytes of value 0 are tolerated only for the
		 * "padded" format.
		 */
		if ((sig_type == 0 && sig_len == FALCON_SIG_PADDED_SIZE(logn))
			|| sig_type == FALCON_SIG_PADDED)
		{
			while (u + v < sig_len) {
				if (es[u + v] != 0) {
					return FALCON_ERR_FORMAT;
				}
				v ++;
			}
		} else {
			return FALCON_ERR_FORMAT;
		}
	}

	/*
	 * Hash message to point.
	 */
	shake256_flip(hash_data);
	if (ct) {
		Zf(hash_to_point_ct)(
			(inner_shake256_context *)hash_data, hm, logn, atmp);
	} else {
		Zf(hash_to_point_vartime)(
			(inner_shake256_context *)hash_data, hm, logn);
	}

	/*
	 * Verify signature.
	 */
	Zf(to_ntt_monty)(h, logn);
	if (!Zf(verify_raw)(hm, sv, h, logn, atmp)) {
		return FALCON_ERR_BADSIG;
	}
	return 0;
}

/* see falcon.h */
int
falcon_verify(const void *sig, size_t sig_len, int sig_type,
	const void *pubkey, size_t pubkey_len,
	const void *data, size_t data_len,
	void *tmp, size_t tmp_len)
{
	shake256_context hd;
	int r;

	r = falcon_verify_start(&hd, sig, sig_len);
	if (r < 0) {
		return r;
	}
	shake256_inject(&hd, data, data_len);
	return falcon_verify_finish(sig, sig_len, sig_type,
		pubkey, pubkey_len, &hd, tmp, tmp_len);
}

/* see falcon.h */
int
falcon_mrm_sign_dyn(shake256_context *rng,
	void *sig, size_t *sig_len,
	const void *privkey, size_t privkey_len,
	const uint16_t *m1, size_t m1_len,
	const void *m2, size_t m2_len,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	const uint8_t *sk;
	int8_t *f, *g, *F, *G;
	uint16_t *c;
	uint8_t *atmp;
	uint16_t h_ntt[1024];
	int16_t s1_buf[1024];
	int16_t s2_buf[1024];
	size_t u, v, n, lambda, gamma, k, part2_len, es_max;
	unsigned oldcw;
	uint16_t rho[24];
	uint8_t *es;

	if (privkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	if (m2_len > 0 && m2 == NULL) {
		return FALCON_ERR_BADARG;
	}
	sk = privkey;
	if ((sk[0] & 0xF0) != 0x50) {
		return FALCON_ERR_FORMAT;
	}
	logn = sk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (!mrm_get_params(logn, &lambda, &gamma, &k)) {
		return FALCON_ERR_BADARG;
	}
	if (privkey_len != FALCON_PRIVKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (m1 == NULL || m1_len != k) {
		return FALCON_ERR_BADARG;
	}
	part2_len = FALCON_SIG_PADDED_SIZE(logn) - 41;
	if (*sig_len < (3 + part2_len)
		|| tmp_len < FALCON_TMPSIZE_MRM_SIGN(logn))
	{
		return FALCON_ERR_SIZE;
	}
	for (u = 0; u < k; u ++) {
		if (m1[u] >= FALCON_Q) {
			return FALCON_ERR_BADARG;
		}
	}

	n = (size_t)1 << logn;
	f = (int8_t *)tmp;
	g = f + n;
	F = g + n;
	G = F + n;
	c = (uint16_t *)(G + n);
	atmp = align_u64(c + n);

	u = 1;
	v = Zf(trim_i8_decode)(f, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(g, logn, Zf(max_fg_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	v = Zf(trim_i8_decode)(F, logn, Zf(max_FG_bits)[logn],
		sk + u, privkey_len - u);
	if (v == 0) {
		return FALCON_ERR_FORMAT;
	}
	u += v;
	if (u != privkey_len) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(complete_private)(G, f, g, F, logn, atmp)) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(compute_public)(h_ntt, f, g, logn, atmp)) {
		return FALCON_ERR_INTERNAL;
	}
	Zf(to_ntt_monty)(h_ntt, logn);

	for (;;) {
		size_t s1_len;

		mrm_sample_zq(rng, rho, gamma);
		if (!mrm_hash_h1(c, lambda, logn, rho, gamma, m1, k, m2, m2_len)) {
			return FALCON_ERR_INTERNAL;
		}
		if (!mrm_hash_h2(c + lambda, n - lambda, logn, c, lambda)) {
			return FALCON_ERR_INTERNAL;
		}
		for (u = 0; u < gamma; u ++) {
			c[lambda + u] = mrm_add_modq(c[lambda + u], rho[u]);
		}
		for (u = 0; u < k; u ++) {
			c[lambda + gamma + u] = mrm_add_modq(
				c[lambda + gamma + u], m1[u]);
		}

		oldcw = set_fpu_cw(2);
		Zf(sign_dyn)(s2_buf, (inner_shake256_context *)rng,
			f, g, F, G, c, logn, atmp);
		set_fpu_cw(oldcw);

		/* Directly compute s1 = c - s2*h (h_ntt is in NTT+Montgomery form). */
		Zf(compute_s1)(s1_buf, c, s2_buf, h_ntt, logn, atmp);

		/* Sanity check: sign_dyn guarantees this always passes. */
		if (!Zf(is_short)(s1_buf, s2_buf, logn)) {
			return FALCON_ERR_INTERNAL;
		}

		es = sig;
		es[0] = 0x70 + logn;
		es_max = *sig_len;
		if (es_max <= (3 + part2_len)) {
			return FALCON_ERR_SIZE;
		}
		s1_len = Zf(comp_encode)(NULL, 0, s1_buf, logn);
		if (s1_len == 0) {
			continue;
		}
		if ((3 + part2_len + s1_len) > es_max) {
			return FALCON_ERR_SIZE;
		}
		v = Zf(comp_encode)(es + 3, s1_len, s1_buf, logn);
		if (v != s1_len) {
			return FALCON_ERR_INTERNAL;
		}
		if (!mrm_encode_padded_comp(es + 3 + s1_len, part2_len, s2_buf, logn))
		{
			continue;
		}
		es[1] = (uint8_t)(s1_len >> 8);
		es[2] = (uint8_t)s1_len;
		*sig_len = 3 + s1_len + part2_len;
		return 0;
	}
}

/* see falcon.h */
int
falcon_mrm_verify(const void *sig, size_t sig_len,
	const void *pubkey, size_t pubkey_len,
	const void *m2, size_t m2_len,
	uint16_t *m1_out, size_t m1_out_len,
	void *tmp, size_t tmp_len)
{
	unsigned logn;
	const uint8_t *pk, *es;
	uint16_t *h, *h2;
	int16_t *s1, *s2;
	uint8_t *atmp;
	size_t u, v, n, lambda, gamma, k, part2_len, s1_len;
	uint16_t rho[24];
	uint16_t c1_check[38];

	if (sig_len < 1 || pubkey_len == 0) {
		return FALCON_ERR_FORMAT;
	}
	if (m2_len > 0 && m2 == NULL) {
		return FALCON_ERR_BADARG;
	}
	pk = pubkey;
	es = sig;
	if ((pk[0] & 0xF0) != 0x00) {
		return FALCON_ERR_FORMAT;
	}
	logn = pk[0] & 0x0F;
	if (logn < 1 || logn > 10) {
		return FALCON_ERR_FORMAT;
	}
	if (!mrm_get_params(logn, &lambda, &gamma, &k)) {
		return FALCON_ERR_BADARG;
	}
	if (es[0] != (uint8_t)(0x70 + logn)) {
		return FALCON_ERR_BADSIG;
	}
	part2_len = FALCON_SIG_PADDED_SIZE(logn) - 41;
	if (sig_len < (3 + part2_len)) {
		return FALCON_ERR_FORMAT;
	}
	s1_len = ((size_t)es[1] << 8) | es[2];
	if (sig_len != (3 + s1_len + part2_len)) {
		return FALCON_ERR_FORMAT;
	}
	if (pubkey_len != FALCON_PUBKEY_SIZE(logn)) {
		return FALCON_ERR_FORMAT;
	}
	if (m1_out == NULL || m1_out_len != k) {
		return FALCON_ERR_BADARG;
	}
	if (tmp_len < FALCON_TMPSIZE_MRM_VERIFY(logn)) {
		return FALCON_ERR_SIZE;
	}

	n = (size_t)1 << logn;
	h = (uint16_t *)align_u16(tmp);
	s1 = (int16_t *)(h + n);
	s2 = s1 + n;
	atmp = (uint8_t *)(s2 + n);

	if (Zf(modq_decode)(h, logn, pk + 1, pubkey_len - 1)
		!= pubkey_len - 1)
	{
		return FALCON_ERR_FORMAT;
	}
	v = Zf(comp_decode)(s1, logn, es + 3, s1_len);
	if (v == 0 || v != s1_len) {
		return FALCON_ERR_FORMAT;
	}
	if (!mrm_decode_padded_comp(s2, logn, es + 3 + s1_len, part2_len)) {
		return FALCON_ERR_FORMAT;
	}
	if (!Zf(is_short)(s1, s2, logn)) {
		return FALCON_ERR_BADSIG;
	}

	Zf(compute_c0)(h, s1, s2, h, logn, atmp);
	h2 = (uint16_t *)s2;
	if (!mrm_hash_h2(h2, n - lambda, logn, h, lambda)) {
		return FALCON_ERR_INTERNAL;
	}
	for (u = 0; u < gamma; u ++) {
		rho[u] = mrm_sub_modq(h[lambda + u], h2[u]);
	}
	for (u = 0; u < k; u ++) {
		m1_out[u] = mrm_sub_modq(h[lambda + gamma + u], h2[gamma + u]);
	}
	if (!mrm_hash_h1(c1_check, lambda, logn, rho, gamma,
		m1_out, k, m2, m2_len))
	{
		return FALCON_ERR_INTERNAL;
	}
	for (u = 0; u < lambda; u ++) {
		if (c1_check[u] != h[u]) {
			return FALCON_ERR_BADSIG;
		}
	}
	return 0;
}

/* see falcon.h */
int
falcon_mrm_encode_bits(uint16_t *m1, size_t m1_len,
	const void *msg_bits, size_t msg_bit_len, unsigned logn)
{
	const uint8_t *src;
	size_t i, j, lambda, gamma, k, need_bits;

	if (!mrm_get_params(logn, &lambda, &gamma, &k)) {
		return FALCON_ERR_BADARG;
	}
	(void)lambda;
	(void)gamma;
	need_bits = 163 * (k / 12) + 27 * ((k % 12) / 2);
	if (m1 == NULL || m1_len != k || msg_bit_len != need_bits) {
		return FALCON_ERR_BADARG;
	}
	if (msg_bit_len > 0 && msg_bits == NULL) {
		return FALCON_ERR_BADARG;
	}
	src = msg_bits;
	i = 0;
	j = 0;
	while (msg_bit_len - i >= 163) {
		uint64_t x[3];
		size_t t;

		mrm_read_bits_u192(x, src, i, 163);
		for (t = 0; t < 12; t ++) {
			m1[j + t] = (uint16_t)mrm_u192_div_small(x, FALCON_Q);
		}
		i += 163;
		j += 12;
	}
	while (msg_bit_len - i >= 27) {
		uint32_t x;
		size_t t;

		x = 0;
		for (t = 0; t < 27; t ++) {
			x = (x << 1) | mrm_get_bit(src, i + t);
		}
		m1[j + 0] = (uint16_t)(x % FALCON_Q);
		m1[j + 1] = (uint16_t)(x / FALCON_Q);
		i += 27;
		j += 2;
	}
	if (i != msg_bit_len || j != k) {
		return FALCON_ERR_BADARG;
	}
	return 0;
}

/* see falcon.h */
int
falcon_mrm_decode_bits(void *msg_bits, size_t msg_bit_len,
	const uint16_t *m1, size_t m1_len, unsigned logn)
{
	uint8_t *dst;
	size_t i, j, r, lambda, gamma, k, need_bits, msg_len;

	if (!mrm_get_params(logn, &lambda, &gamma, &k)) {
		return FALCON_ERR_BADARG;
	}
	(void)lambda;
	(void)gamma;
	need_bits = 163 * (k / 12) + 27 * ((k % 12) / 2);
	if (m1 == NULL || m1_len != k || msg_bit_len != need_bits) {
		return FALCON_ERR_BADARG;
	}
	if (msg_bit_len > 0 && msg_bits == NULL) {
		return FALCON_ERR_BADARG;
	}
	dst = msg_bits;
	msg_len = (msg_bit_len + 7) >> 3;
	memset(dst, 0, msg_len);
	i = 0;
	j = 0;
	r = msg_bit_len;
	while (r >= 163) {
		uint64_t x[3];
		size_t t;

		x[0] = 0;
		x[1] = 0;
		x[2] = 0;
		for (t = 12; t > 0; t --) {
			uint16_t z;

			z = m1[j + t - 1];
			if (z >= FALCON_Q) {
				return FALCON_ERR_FORMAT;
			}
			if (mrm_u192_muladd_small(x, FALCON_Q, z) != 0) {
				return FALCON_ERR_FORMAT;
			}
		}
		if ((x[2] >> 35) != 0) {
			return FALCON_ERR_FORMAT;
		}
		mrm_write_bits_u192(dst, i, 163, x);
		j += 12;
		i += 163;
		r -= 163;
	}
	while (r >= 27) {
		uint32_t x;
		size_t t;

		if (m1[j] >= FALCON_Q || m1[j + 1] >= FALCON_Q) {
			return FALCON_ERR_FORMAT;
		}
		x = (uint32_t)m1[j] + (uint32_t)FALCON_Q * (uint32_t)m1[j + 1];
		if (x >= (1u << 27)) {
			return FALCON_ERR_FORMAT;
		}
		for (t = 0; t < 27; t ++) {
			mrm_set_bit(dst, i + t, (uint8_t)((x >> (26 - t)) & 1u));
		}
		j += 2;
		i += 27;
		r -= 27;
	}
	if (r != 0 || j != k) {
		return FALCON_ERR_BADARG;
	}
	return 0;
}
