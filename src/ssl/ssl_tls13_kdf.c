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

/* see inner.h */
void
br_tls13_extract(const br_hash_class *h, const void *salt,
	const void *ikm, size_t ikm_len, void *out)
{
	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char zero[64];

	memset(zero, 0, sizeof zero);
	if (ikm == NULL) {
		ikm_len = br_digest_size(h);
		ikm = zero;
	}
	br_hmac_key_init(&kc, h, salt == NULL ? zero : salt, br_digest_size(h));
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, ikm, ikm_len);
	br_hmac_out(&hc, out);
}

/* see inner.h */
void
br_tls13_expand_label(const br_hash_class *h, const void *secret,
	const char *label, const void *data, size_t data_len,
	void *out, size_t out_len)
{
	static const char prefix[] PROGMEM = "tls13 ";

	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char head[3], tmp[64], *buf;
	size_t label_len, hlen, clen, u;
	unsigned char x;

	label_len = strlen_P(label);
	hlen = br_digest_size(h);
	br_hmac_key_init(&kc, h, secret, hlen);
	br_enc16be(head, out_len);
	head[2] = (unsigned char)((sizeof prefix) - 1 + label_len);
	buf = out;
	for (x = 1; out_len > 0; x ++) {
		unsigned char y;

		br_hmac_init(&hc, &kc, 0);
		if (x > 1) {
			br_hmac_update(&hc, tmp, hlen);
		}
		br_hmac_update(&hc, head, sizeof head);
		for (u = 0; u < (sizeof prefix) - 1; u ++) {
			y = pgm_read_byte(prefix + u);
			br_hmac_update(&hc, &y, 1);
		}
		for (u = 0; u < label_len; u ++) {
			y = pgm_read_byte(label + u);
			br_hmac_update(&hc, &y, 1);
		}
		y = (unsigned char)data_len;
		br_hmac_update(&hc, &y, 1);
		br_hmac_update(&hc, data, data_len);
		br_hmac_update(&hc, &x, 1);
		br_hmac_out(&hc, tmp);
		clen = out_len < hlen ? out_len : hlen;
		memcpy(buf, tmp, clen);
		buf += clen;
		out_len -= clen;
	}
}

/* see inner.h */
void
br_tls13_next_stage(const br_hash_class *h, const void *secret, void *out)
{
	br_hash_compat_context hc;
	unsigned char hv[64];

	hc.vtable = h;
	h->init(&hc.vtable);
	h->out(&hc.vtable, hv);
	br_tls13_expand_label(h, secret, PSTR("derived"),
		hv, br_digest_size(h), out, br_digest_size(h));
}
