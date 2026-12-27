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
int
br_ssl_client13_start(br_ssl_client_context *cc, const char *server_name,
	void (*hsinit)(void *), void (*hsrun)(void *))
{
	size_t n;

	br_ssl_engine_set_buffer(&cc->eng, NULL, 0, 0);
	br_ssl_client_forget_session(cc);
	cc->eng.session.version = 0;
	cc->eng.selected_protocol = 0;
	cc->eng.close_received = 0;
	if (!br_ssl_engine_init_rand(&cc->eng)) {
		return 0;
	}

	cc->eng.reneg = 0;

	/*
	 * The record which contains the first ClientHello should use the
	 * TLS 1.0 version, for compatibility with old servers.
	 */
	cc->eng.version_out = BR_TLS10;

	if (server_name == NULL) {
		cc->eng.server_name[0] = 0;
	} else {
		n = strlen(server_name) + 1;
		if (n > sizeof cc->eng.server_name) {
			br_ssl_engine_fail(&cc->eng, BR_ERR_BAD_PARAM);
			return 0;
		}
		memcpy(cc->eng.server_name, server_name, n);
	}

	br_ssl_engine_hs_reset(&cc->eng, hsinit, hsrun);
	return br_ssl_engine_last_error(&cc->eng) == BR_ERR_OK;
}

/* see bearssl_ssl.h */
int
br_ssl_client_reset_tls13(br_ssl_client_context *cc, const char *server_name)
{
	return br_ssl_client13_start(cc, server_name,
		br_ssl_hs_client13_init_main, br_ssl_hs_client13_run);
}
