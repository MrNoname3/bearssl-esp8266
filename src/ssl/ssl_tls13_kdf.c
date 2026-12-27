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

	if (ikm == NULL) {
		ikm_len = br_digest_size(h);
		memset(zero, 0, ikm_len);
		ikm = zero;
	}
	br_hmac_key_init(&kc, h, salt, salt == NULL ? 0 : br_digest_size(h));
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
	/*
	 * Since the output is never longer than the hash output, a single
	 * HMAC invocation, with counter value 1, is enough.
	 */
	static const char prefix[] PROGMEM = "tls13 ";

	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char tmp[64];
	size_t label_len;

	label_len = strlen_P(label);
	br_hmac_key_init(&kc, h, secret, br_digest_size(h));
	br_hmac_init(&hc, &kc, 0);
	br_enc16be(tmp, out_len);
	tmp[2] = (unsigned char)((sizeof prefix) - 1 + label_len);
	br_hmac_update(&hc, tmp, 3);
	memcpy_P(tmp, prefix, (sizeof prefix) - 1);
	memcpy_P(tmp + (sizeof prefix) - 1, label, label_len);
	br_hmac_update(&hc, tmp, (sizeof prefix) - 1 + label_len);
	tmp[0] = (unsigned char)data_len;
	br_hmac_update(&hc, tmp, 1);
	br_hmac_update(&hc, data, data_len);
	tmp[0] = 1;
	br_hmac_update(&hc, tmp, 1);
	br_hmac_out(&hc, tmp);
	memcpy(out, tmp, out_len);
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
