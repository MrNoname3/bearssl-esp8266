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
int
br_ssl_key_export_tls13(br_ssl_engine_context *cc,
	void *dst, size_t len, const char *label,
	const void *context, size_t context_len)
{
	const br_hash_class *h;
	br_hash_compat_context hc;
	unsigned char hv[64], secret[64];
	size_t hlen;

	if (cc->application_data != 1 || cc->session.version != BR_TLS13) {
		return 0;
	}
	h = br_ssl_engine_tls13_hash(cc, cc->session.cipher_suite);
	hlen = br_digest_size(h);
	if (len > 255 * hlen || strlen_P(label) > 249) {
		return 0;
	}
	hc.vtable = h;
	h->init(&hc.vtable);
	h->out(&hc.vtable, hv);
	br_tls13_expand_label(h, cc->session.master_secret,
		label, hv, hlen, secret, hlen);
	h->init(&hc.vtable);
	if (context_len > 0) {
		h->update(&hc.vtable, context, context_len);
	}
	h->out(&hc.vtable, hv);
	br_tls13_expand_label(h, secret, PSTR("exporter"), hv, hlen, dst, len);
	memset(secret, 0, sizeof secret);
	return 1;
}
