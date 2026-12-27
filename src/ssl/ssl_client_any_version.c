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
 * Handshake processor which starts as the one for TLS 1.3. If the server
 * selects an older version, then the TLS 1.3 processor sets that version in
 * the context, and leaves the remaining length of the ServerHello and the
 * cipher suite on its stack: the processor for older versions reads the
 * rest of the message, and runs the connection from then on.
 */
static void
any_version_run(void *t0ctx)
{
	br_ssl_engine_context *cc;
	uint32_t lim, suite;

	br_ssl_hs_client13_run(t0ctx);

	/*
	 * The "address" computation is the one of the T0 code (see the
	 * ENG macro in ssl_hs_common.t0).
	 */
	cc = (br_ssl_engine_context *)(void *)((unsigned char *)t0ctx
		- offsetof(br_ssl_engine_context, cpu));
	if (cc->session.version == 0 || cc->session.version >= BR_TLS13
		|| br_ssl_engine_last_error(cc) != BR_ERR_OK)
	{
		return;
	}
	suite = cc->cpu.dp[-1];
	lim = cc->cpu.dp[-2];
	cc->cpu.dp = cc->dp_stack;
	cc->cpu.rp = cc->rp_stack;
	br_ssl_hs_client_init_main_server_hello(&cc->cpu);
	*cc->cpu.dp ++ = lim;
	*cc->cpu.dp ++ = suite;
	cc->hsrun = br_ssl_hs_client_run;
	br_ssl_hs_client_run(t0ctx);
}

/* see bearssl_ssl.h */
int
br_ssl_client_reset_any_version(br_ssl_client_context *cc,
	const char *server_name)
{
	return br_ssl_client13_start(cc, server_name,
		br_ssl_hs_client13_init_main_any_version, any_version_run);
}
