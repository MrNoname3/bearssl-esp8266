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

/* see bearssl_ssl.h */
void
br_ssl_client_init_full_any_version(br_ssl_client_context *cc,
	br_x509_minimal_context *xc,
	const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num)
{
	uint16_t suites[BR_MAX_CIPHER_SUITES];
	size_t num;

	/*
	 * The TLS 1.3 suites go before the ones for older versions, in the
	 * same order as in br_ssl_client_init_full_tls13().
	 */
	br_ssl_client_init_full(cc, xc, trust_anchors, trust_anchors_num);
	suites[0] = BR_TLS13_CHACHA20_POLY1305_SHA256;
	suites[1] = BR_TLS13_AES_128_GCM_SHA256;
	suites[2] = BR_TLS13_AES_256_GCM_SHA384;
	num = cc->eng.suites_num;
	if (num > BR_MAX_CIPHER_SUITES - 3) {
		num = BR_MAX_CIPHER_SUITES - 3;
	}
	memcpy(suites + 3, cc->eng.suites_buf, num * sizeof suites[0]);
	br_ssl_engine_set_suites(&cc->eng, suites, num + 3);
	br_ssl_engine_set_versions(&cc->eng, BR_TLS12, BR_TLS13);
	br_ssl_client_set_default_rsapss(cc);
}
