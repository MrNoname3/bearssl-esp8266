/*
 * Copyright (c) 2026 The BearSSL contributors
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
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND 
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include "inner.h"

/*
 * For versions older than TLS 1.3, this handler calls the one which
 * br_ssl_client_set_single_rsa() installs, on the same context.
 */

static void
cc_none0(const br_ssl_client_certificate_class **pctx)
{
	(void)pctx;
}

static void
cc_none1(const br_ssl_client_certificate_class **pctx, size_t len)
{
	(void)pctx;
	(void)len;
}

static void
cc_none2(const br_ssl_client_certificate_class **pctx,
	const unsigned char *data, size_t len)
{
	(void)pctx;
	(void)data;
	(void)len;
}

static void
cc_choose(const br_ssl_client_certificate_class **pctx,
	const br_ssl_client_context *cc, uint32_t auth_types,
	br_ssl_client_certificate *choices)
{
	br_ssl_client_certificate_rsapss_context *zc;
	int x;

	zc = (br_ssl_client_certificate_rsapss_context *)pctx;
	if (cc->eng.session.version < BR_TLS13) {
		zc->rsa_vtable->choose(pctx, cc, auth_types, choices);
		return;
	}
	x = br_ssl_choose_hash((unsigned)(auth_types >> 16));
	if (x == 0) {
		memset(choices, 0, sizeof *choices);
		return;
	}
	choices->auth_type = BR_AUTH_RSA;
	choices->hash_id = x;
	choices->chain = zc->rsa.chain;
	choices->chain_len = zc->rsa.chain_len;
}

static size_t
cc_do_sign(const br_ssl_client_certificate_class **pctx,
	int hash_id, size_t hv_len, unsigned char *data, size_t len)
{
	br_ssl_client_certificate_rsapss_context *zc;
	const br_hash_class *hc;
	unsigned char hv[64];
	size_t sig_len;

	zc = (br_ssl_client_certificate_rsapss_context *)pctx;
	if (zc->cc->eng.session.version < BR_TLS13) {
		return zc->rsa_vtable->do_sign(
			pctx, hash_id, hv_len, data, len);
	}
	hc = br_multihash_getimpl(&zc->cc->eng.mhash, hash_id);
	sig_len = (zc->rsa.sk->n_bitlen + 7) >> 3;
	if (hc == NULL || len < sig_len) {
		return 0;
	}
	memcpy(hv, data, hv_len);
	return zc->irsapsssign(&zc->cc->eng.rng.vtable, hc, hc,
		hv, hv_len, zc->rsa.sk, data) ? sig_len : 0;
}

static const br_ssl_client_certificate_class ccert_vtable PROGMEM = {
	sizeof(br_ssl_client_certificate_rsapss_context),
	cc_none0, /* start_name_list */
	cc_none1, /* start_name */
	cc_none2, /* append_name */
	cc_none0, /* end_name */
	cc_none0, /* end_name_list */
	cc_choose,
	0,
	cc_do_sign
};

/* see bearssl_ssl.h */
void
br_ssl_client_set_single_rsapss(br_ssl_client_context *cc,
	const br_x509_certificate *chain, size_t chain_len,
	const br_rsa_private_key *sk, br_rsa_pkcs1_sign irsasign,
	br_rsa_pss_sign irsapsssign)
{
	br_ssl_client_certificate_rsapss_context *zc;

	br_ssl_client_set_single_rsa(cc, chain, chain_len, sk, irsasign);
	zc = &cc->client_auth.single_rsapss;
	zc->rsa_vtable = zc->rsa.vtable;
	zc->rsa.vtable = &ccert_vtable;
	zc->irsapsssign = irsapsssign;
	zc->cc = cc;
}
