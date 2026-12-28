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
 * Length of the content type and authentication tag which are added to
 * each record.
 */
#define OVERHEAD   17

/*
 * Encrypt or decrypt a record, and compute its authentication tag.
 */
static void
tls13_process(br_sslrec_tls13_context *cc,
	void *data, size_t len, void *tag, int encrypt)
{
	unsigned char header[5];
	unsigned char nonce[12];
	unsigned char footer[16];
	uint64_t seq;
	size_t u;

	/*
	 * The authenticated header is the record header, as sent on the
	 * wire: the actual record type is within the encrypted data.
	 */
	header[0] = BR_SSL_APPLICATION_DATA;
	br_enc16be(header + 1, BR_TLS12);
	br_enc16be(header + 3, len + 16);

	seq = cc->seq ++;
	memcpy(nonce, cc->iv, sizeof nonce);
	for (u = 0; u < 8; u ++) {
		nonce[11 - u] ^= (unsigned char)seq;
		seq >>= 8;
	}

	if (cc->ichacha != 0) {
		cc->u.chapol.ipoly(cc->u.chapol.key, nonce, data, len,
			header, sizeof header, tag, cc->ichacha, encrypt);
		return;
	}

	/*
	 * GCM authenticates the encrypted data, hence the order.
	 */
	if (encrypt) {
		cc->u.gcm.bc.vtable->run(&cc->u.gcm.bc.vtable,
			nonce, 2, data, len);
	}
	br_enc64be(footer, (uint64_t)(sizeof header) << 3);
	br_enc64be(footer + 8, (uint64_t)len << 3);
	memset(tag, 0, 16);
	cc->u.gcm.gh(tag, cc->u.gcm.h, header, sizeof header);
	cc->u.gcm.gh(tag, cc->u.gcm.h, data, len);
	cc->u.gcm.gh(tag, cc->u.gcm.h, footer, sizeof footer);
	cc->u.gcm.bc.vtable->run(&cc->u.gcm.bc.vtable, nonce, 1, tag, 16);
	if (!encrypt) {
		cc->u.gcm.bc.vtable->run(&cc->u.gcm.bc.vtable,
			nonce, 2, data, len);
	}
}

static int
tls13_check_length(const br_sslrec_tls13_context *cc, size_t rlen)
{
	if (*cc->record_type == BR_SSL_CHANGE_CIPHER_SPEC) {
		return cc->ignore_ccs && rlen == 1;
	}
	return rlen >= OVERHEAD && rlen <= (16384 + 256);
}

static unsigned char *
tls13_decrypt(br_sslrec_tls13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	size_t u, len;
	unsigned char tag[16];
	unsigned bad;

	(void)version;
	buf = data;

	/*
	 * A ChangeCipherSpec is not encrypted. Its length was already
	 * verified. The engine skips records which yield no data.
	 */
	if (record_type == BR_SSL_CHANGE_CIPHER_SPEC) {
		if (buf[0] != 1) {
			return NULL;
		}
		*data_len = 0;
		return buf;
	}
	if (record_type != BR_SSL_APPLICATION_DATA) {
		return NULL;
	}

	len = *data_len - 16;
	tls13_process(cc, buf, len, tag, 0);
	bad = 0;
	for (u = 0; u < 16; u ++) {
		bad |= tag[u] ^ buf[len + u];
	}
	if (bad) {
		return NULL;
	}

	/*
	 * The length limit includes the padding (RFC 8446, section 5.4).
	 */
	if (len > 16384 + 1) {
		return NULL;
	}

	/*
	 * Remove the padding; the last non-zero byte is the record type.
	 */
	while (len > 0 && buf[len - 1] == 0) {
		len --;
	}
	if (len == 0) {
		return NULL;
	}
	len --;
	switch (buf[len]) {
	case BR_SSL_APPLICATION_DATA:
		break;
	case BR_SSL_ALERT:
	case BR_SSL_HANDSHAKE:
		/*
		 * Empty records of these types are forbidden.
		 */
		if (len > 0) {
			break;
		}
		/* fall through */
	default:
		return NULL;
	}
	*cc->record_type = buf[len];
	*data_len = len;
	return buf;
}

/* see bearssl_ssl.h */
const br_sslrec_in_class br_sslrec_in_tls13_vtable PROGMEM = {
	sizeof(br_sslrec_tls13_context),
	(int (*)(const br_sslrec_in_class *const *, size_t))
		&tls13_check_length,
	(unsigned char *(*)(const br_sslrec_in_class **,
		int, unsigned, void *, size_t *))
		&tls13_decrypt
};

static void
tls13_max_plaintext(const br_sslrec_tls13_context *cc,
	size_t *start, size_t *end)
{
	size_t len;

	(void)cc;
	len = *end - *start - OVERHEAD;
	if (len > 16384) {
		len = 16384;
	}
	*end = *start + len;
}

static unsigned char *
tls13_encrypt(br_sslrec_tls13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	size_t len;

	(void)version;
	buf = data;
	len = *data_len;
	buf[len ++] = (unsigned char)record_type;
	tls13_process(cc, buf, len, buf + len, 1);
	buf -= 5;
	buf[0] = BR_SSL_APPLICATION_DATA;
	br_enc16be(buf + 1, BR_TLS12);
	br_enc16be(buf + 3, len + 16);
	*data_len = len + 21;
	return buf;
}

/* see bearssl_ssl.h */
const br_sslrec_out_class br_sslrec_out_tls13_vtable PROGMEM = {
	sizeof(br_sslrec_tls13_context),
	(void (*)(const br_sslrec_out_class *const *, size_t *, size_t *))
		&tls13_max_plaintext,
	(unsigned char *(*)(const br_sslrec_out_class **,
		int, unsigned, void *, size_t *))
		&tls13_encrypt
};

/* see inner.h */
const br_hash_class *
br_ssl_engine_tls13_hash(br_ssl_engine_context *cc, unsigned suite)
{
	switch (suite) {
	case BR_TLS13_AES_128_GCM_SHA256:
		return (cc->iaes_ctr == NULL || cc->ighash == 0) ? NULL
			: br_ssl_engine_get_hash(cc, br_sha256_ID);
	case BR_TLS13_AES_256_GCM_SHA384:
		return (cc->iaes_ctr == NULL || cc->ighash == 0) ? NULL
			: br_ssl_engine_get_hash(cc, br_sha384_ID);
	case BR_TLS13_CHACHA20_POLY1305_SHA256:
		return (cc->ichacha == 0 || cc->ipoly == 0) ? NULL
			: br_ssl_engine_get_hash(cc, br_sha256_ID);
	default:
		return NULL;
	}
}

/*
 * Set the keys for the negotiated cipher suite.
 */
static void
tls13_init(br_ssl_engine_context *cc,
	br_sslrec_tls13_context *rc, const void *secret)
{
	const br_hash_class *h;
	unsigned suite;
	unsigned char key[32], tmp[48];

	/*
	 * The secret is copied first since it may come from a structure
	 * which shares its storage with the record context.
	 */
	suite = cc->session.cipher_suite;
	h = br_ssl_engine_tls13_hash(cc, suite);
	memcpy(tmp, secret, br_digest_size(h));
	memcpy(rc->secret, tmp, br_digest_size(h));
	rc->seq = 0;
	br_tls13_expand_label(h, tmp, PSTR("iv"), NULL, 0, rc->iv, sizeof rc->iv);
	if (suite == BR_TLS13_CHACHA20_POLY1305_SHA256) {
		br_tls13_expand_label(h, tmp, PSTR("key"), NULL, 0,
			rc->u.chapol.key, sizeof rc->u.chapol.key);
		rc->u.chapol.ipoly = cc->ipoly;
		rc->ichacha = cc->ichacha;
	} else {
		size_t key_len;

		key_len = (suite == BR_TLS13_AES_128_GCM_SHA256) ? 16 : 32;
		br_tls13_expand_label(h, tmp, PSTR("key"), NULL, 0, key, key_len);
		cc->iaes_ctr->init(&rc->u.gcm.bc.vtable, key, key_len);
		rc->u.gcm.gh = cc->ighash;
		memset(tmp, 0, 12);
		memset(rc->u.gcm.h, 0, sizeof rc->u.gcm.h);
		cc->iaes_ctr->run(&rc->u.gcm.bc.vtable, tmp, 0,
			rc->u.gcm.h, sizeof rc->u.gcm.h);
		rc->ichacha = 0;
	}
}

/* see inner.h */
void
br_ssl_engine_switch_tls13_in(br_ssl_engine_context *cc,
	const void *secret, int ignore_ccs)
{
	tls13_init(cc, &cc->in.tls13, secret);
	cc->in.tls13.vtable.in = &br_sslrec_in_tls13_vtable;
	cc->in.tls13.record_type = &cc->record_type_in;
	cc->in.tls13.ignore_ccs = (unsigned char)ignore_ccs;
	cc->incrypt = 1;
}

/* see inner.h */
void
br_ssl_engine_switch_tls13_out(br_ssl_engine_context *cc, const void *secret)
{
	tls13_init(cc, &cc->out.tls13, secret);
	cc->out.tls13.vtable.out = &br_sslrec_out_tls13_vtable;
}
