import { beforeEach, describe, expect, it, vi } from 'vitest';
import { clearCaches } from '@authxi/js';
import { createAuthxiServer, expressAuthxi } from '../src/index.js';
import type { AuthxiServer, CallbackResult, RequestLike, ResponseLike } from '../src/index.js';
import { CLIENT_ID, CLIENT_SECRET, COOKIE_SECRET, cookieHeaderFrom, ISSUER, REDIRECT_URI, stubIssuer } from './issuer.js';

interface FakeRequest extends RequestLike {
    session?: { userId?: string; idToken?: string };
}

/** Minimal Express-like response: headers, status, end, append, redirect. */
class FakeResponse implements ResponseLike {
    statusCode = 200;
    headers = new Map<string, string | string[]>();
    body: string | undefined;
    ended = false;

    setHeader(name: string, value: string | number | readonly string[]) {
        this.headers.set(name.toLowerCase(), typeof value === 'number' ? String(value) : (value as string | string[]));

        return this;
    }
    getHeader(name: string) {
        return this.headers.get(name.toLowerCase());
    }
    end(body?: string) {
        this.body = body;
        this.ended = true;

        return this;
    }
    get location() {
        return this.getHeader('location') as string | undefined;
    }
    get setCookies(): string[] {
        const value = this.getHeader('set-cookie');

        return value === undefined ? [] : Array.isArray(value) ? value : [value];
    }
}

/** With Express's helpers. */
class ExpressResponse extends FakeResponse {
    append(name: string, value: string | string[]) {
        const prev = this.getHeader(name);
        const list = prev === undefined ? [] : Array.isArray(prev) ? prev : [String(prev)];
        this.setHeader(name, [...list, ...(Array.isArray(value) ? value : [value])]);

        return this;
    }
    redirect(url: string) {
        this.statusCode = 302;
        this.setHeader('location', url);
        this.end();
    }
    cookie(name: string, value: string) {
        return this.append('Set-Cookie', `${name}=${value}; Path=/; HttpOnly`);
    }
}

const req = (url: string, extra: Partial<FakeRequest> = {}): FakeRequest => ({
    method: 'GET',
    url,
    originalUrl: url,
    headers: {},
    ...extra,
});

describe('expressAuthxi', () => {
    let issuer: ReturnType<typeof stubIssuer>;
    let authxi: AuthxiServer;
    let signIns: CallbackResult[];
    let middleware: ReturnType<typeof expressAuthxi<FakeRequest, ExpressResponse>>;

    beforeEach(() => {
        clearCaches();
        issuer = stubIssuer();
        authxi = createAuthxiServer({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            cookieSecret: COOKIE_SECRET,
            fetch: issuer.fetch,
        });
        signIns = [];
        middleware = expressAuthxi<FakeRequest, ExpressResponse>(authxi, {
            onSignIn(request, res, result) {
                signIns.push(result);
                request.session = { userId: result.user.id, idToken: result.idToken };
                res.cookie('app_session', 'sess_1');
                res.redirect(result.returnTo);
            },
            getIdToken: (request) => request.session?.idToken,
            onSignOut(request) {
                request.session = undefined;
            },
        });
    });

    it('passes other requests through', async () => {
        const next = vi.fn();
        await middleware(req('/billing'), new ExpressResponse(), next);
        await middleware(req('/login', { method: 'POST' }), new ExpressResponse(), next);
        expect(next).toHaveBeenCalledTimes(2);
        expect(next).toHaveBeenCalledWith();
    });

    it('runs the whole round trip and lands on returnTo', async () => {
        const loginRes = new ExpressResponse();
        await middleware(req('/login?returnTo=%2Fbilling%2Finvoices%3Ftab%3Ddue'), loginRes);
        expect(loginRes.statusCode).toBe(302);
        expect(loginRes.location).toMatch(new RegExp(`^${ISSUER}/authorize\\?`));
        expect(loginRes.setCookies).toHaveLength(1);

        const callback = issuer.authorize(loginRes.location!);
        expect(callback.startsWith('/auth/callback?')).toBe(true);
        const callbackReq = req(callback, { headers: { cookie: cookieHeaderFrom(loginRes.setCookies[0]) } });
        const callbackRes = new ExpressResponse();
        await middleware(callbackReq, callbackRes);

        expect(signIns).toHaveLength(1);
        expect(callbackReq.session?.userId).toBe('usr_42');
        expect(callbackRes.statusCode).toBe(302);
        expect(callbackRes.location).toBe('/billing/invoices?tab=due');
        // Both the cleared transaction cookie and the app's own session cookie.
        expect(callbackRes.setCookies).toHaveLength(2);
        expect(callbackRes.setCookies[0]).toMatch(/^authxi_tx=; .*Max-Age=0/);
        expect(callbackRes.setCookies[1]).toMatch(/^app_session=sess_1/);

        const logoutRes = new ExpressResponse();
        await middleware(req('/logout', { session: callbackReq.session }), logoutRes);
        const logout = new URL(logoutRes.location!);
        expect(logout.origin + logout.pathname).toBe(`${ISSUER}/logout`);
        expect(logout.searchParams.get('id_token_hint')).toBe(signIns[0].idToken);
        expect(logout.searchParams.get('post_logout_redirect_uri')).toBe('https://app.acme.test/');
    });

    it('falls back to "/" for an unsafe returnTo', async () => {
        const res = new ExpressResponse();
        await middleware(req('/login?returnTo=https%3A%2F%2Fevil.example%2F'), res);
        const callback = issuer.authorize(res.location!);
        const back = new ExpressResponse();
        await middleware(req(callback, { headers: { cookie: cookieHeaderFrom(res.setCookies[0]) } }), back);
        expect(back.location).toBe('/');
    });

    it('shows a plain-text error and clears the cookie on access_denied (default onError)', async () => {
        const loginRes = new ExpressResponse();
        await middleware(req('/login'), loginRes);
        const state = new URL(loginRes.location!).searchParams.get('state');
        const res = new ExpressResponse();
        await middleware(
            req(`/auth/callback?error=access_denied&error_description=Only%20acme.test%20accounts.&state=${state}`, {
                headers: { cookie: cookieHeaderFrom(loginRes.setCookies[0]) },
            }),
            res,
        );
        expect(res.statusCode).toBe(403);
        expect(res.getHeader('content-type')).toBe('text/plain; charset=utf-8');
        expect(res.body).toBe('Sign-in failed: Only acme.test accounts.');
        expect(res.setCookies[0]).toMatch(/^authxi_tx=; /);
        expect(signIns).toHaveLength(0);
    });

    it('calls onError, and works with a bare node:http-style response', async () => {
        const errors: string[] = [];
        const mw = expressAuthxi(authxi, {
            onSignIn: () => {},
            onError: (_req, res, error) => {
                errors.push(error.code);
                res.statusCode = 302;
                res.setHeader('Location', `/?error=${error.code}`);
                res.end();
            },
        });

        const loginRes = new FakeResponse();
        await mw(req('/login?returnTo=/x'), loginRes);
        expect(loginRes.statusCode).toBe(302);
        expect(loginRes.location).toContain('/authorize?');
        expect(loginRes.setCookies).toHaveLength(1);

        const res = new FakeResponse();
        await mw(req(`/auth/callback?code=c&state=forged`, { headers: { cookie: cookieHeaderFrom(loginRes.setCookies[0]) } }), res);
        expect(errors).toEqual(['state_mismatch']);
        expect(res.location).toBe('/?error=state_mismatch');
        expect(res.setCookies[0]).toMatch(/^authxi_tx=; /);
    });

    it('honours custom paths and hands unexpected failures to next()', async () => {
        const mw = expressAuthxi(authxi, { loginPath: '/auth/login', onSignIn: () => {} });
        const passthrough = vi.fn();
        await mw(req('/login'), new ExpressResponse(), passthrough);
        expect(passthrough).toHaveBeenCalledWith();

        clearCaches();
        const broken = createAuthxiServer({ ...authxi.options, fetch: async () => new Response('down', { status: 503 }) });
        const next = vi.fn();
        await expressAuthxi(broken, { onSignIn: () => {} })(req('/login'), new ExpressResponse(), next);
        expect(next).toHaveBeenCalledWith(expect.objectContaining({ code: 'discovery_failed' }));
    });
});
