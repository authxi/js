import { Readable } from 'node:stream';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { clearCaches } from '@authxi/js';
import { backchannelLogout, createAuthxiServer, expressAuthxi, memoryEndedSessionStore } from '../src/index.js';
import type { AuthxiServer, LogoutToken, RequestLike, ResponseLike } from '../src/index.js';
import { CLIENT_ID, CLIENT_SECRET, COOKIE_SECRET, cookieHeaderFrom, ISSUER, REDIRECT_URI, signJwt, stubIssuer } from './issuer.js';

const EVENT = 'http://schemas.openid.net/event/backchannel-logout';
const LOGOUT_HEADER = { alg: 'RS256', typ: 'logout+jwt', kid: 'k1' };

const otherKey = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
);

let jtiCounter = 0;

function logoutClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);

    return {
        iss: ISSUER,
        aud: CLIENT_ID,
        iat: now,
        exp: now + 120,
        jti: `jti_${++jtiCounter}`,
        sub: 'usr_42',
        sid: 'ses_1',
        events: { [EVENT]: {} },
        ...overrides,
    };
}

function logoutToken(overrides: Record<string, unknown> = {}, header: Record<string, unknown> = LOGOUT_HEADER): Promise<string> {
    const claims = logoutClaims(overrides);
    for (const [key, value] of Object.entries(claims)) {
        if (value === undefined) {
            delete claims[key];
        }
    }

    return signJwt(claims, header);
}

class FakeResponse implements ResponseLike {
    statusCode = 200;
    headers = new Map<string, string | string[]>();
    body: string | undefined;

    setHeader(name: string, value: string | number | readonly string[]) {
        this.headers.set(name.toLowerCase(), typeof value === 'number' ? String(value) : (value as string | string[]));

        return this;
    }
    getHeader(name: string) {
        return this.headers.get(name.toLowerCase());
    }
    end(body?: string) {
        this.body = body;

        return this;
    }
}

/** A `node:http`-style request: headers plus a readable body stream. */
function postRequest(body: string, url = '/auth/backchannel-logout'): RequestLike {
    return Object.assign(Readable.from([Buffer.from(body)]), {
        method: 'POST',
        url,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
}

describe('back-channel logout', () => {
    let authxi: AuthxiServer;

    beforeEach(() => {
        clearCaches();
        authxi = createAuthxiServer({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            cookieSecret: COOKIE_SECRET,
            fetch: stubIssuer().fetch,
        });
    });

    it('accepts a valid logout token and marks its session ended', async () => {
        const token = await logoutToken({ jti: 'jti_valid' });
        expect(await authxi.isSessionEnded('ses_1')).toBe(false);

        const result = await authxi.handleBackchannelLogout(`logout_token=${token}`);
        expect(result.status).toBe(200);
        expect(result.headers['cache-control']).toBe('no-store');
        expect(result.logout).toEqual({ sid: 'ses_1', sub: 'usr_42', jti: 'jti_valid' });
        expect(await authxi.isSessionEnded('ses_1')).toBe(true);
        expect(await authxi.isSessionEnded('ses_other')).toBe(false);
        expect(await authxi.isSessionEnded(null)).toBe(false);
    });

    it('verifyLogoutToken returns sid, sub and jti', async () => {
        await expect(authxi.verifyLogoutToken(await logoutToken({ jti: 'j1', sid: 'ses_9' }))).resolves.toEqual({
            sid: 'ses_9',
            sub: 'usr_42',
            jti: 'j1',
        });
        // Only sid, or only sub, is enough; typ may be left out.
        await expect(authxi.verifyLogoutToken(await logoutToken({ sub: undefined }))).resolves.toMatchObject({ sid: 'ses_1', sub: null });
        await expect(authxi.verifyLogoutToken(await logoutToken({ sid: undefined }))).resolves.toMatchObject({ sid: null, sub: 'usr_42' });
        await expect(authxi.verifyLogoutToken(await logoutToken({}, { alg: 'RS256', kid: 'k1' }))).resolves.toBeTruthy();
    });

    const refused: [string, () => Promise<string>, RegExp][] = [
        ['a wrong signature', async () => signJwt(logoutClaims(), LOGOUT_HEADER, otherKey.privateKey), /signature/],
        ['another issuer', () => logoutToken({ iss: 'https://evil.authxi.test' }), /issued by/],
        ['another audience', () => logoutToken({ aud: 'app_other' }), /different application/],
        [
            'an expired token',
            () => logoutToken({ iat: Math.floor(Date.now() / 1000) - 600, exp: Math.floor(Date.now() / 1000) - 300 }),
            /expired/,
        ],
        ['no events claim', () => logoutToken({ events: undefined }), /event/],
        ['events without the logout event', () => logoutToken({ events: { 'https://example.test/other': {} } }), /event/],
        ['a nonce', () => logoutToken({ nonce: 'n-1' }), /nonce/],
        ['a wrong typ', () => logoutToken({}, { alg: 'RS256', typ: 'JWT', kid: 'k1' }), /typ/],
        ['neither sid nor sub', () => logoutToken({ sid: undefined, sub: undefined }), /neither sid nor sub/],
        ['no jti', () => logoutToken({ jti: undefined }), /jti/],
        ['not a JWT', async () => 'garbage', /JWT/],
    ];

    for (const [name, make, message] of refused) {
        it(`refuses ${name}`, async () => {
            const token = await make();
            await expect(authxi.verifyLogoutToken(token)).rejects.toMatchObject({
                code: 'invalid_token',
                message: expect.stringMatching(message),
            });
            const result = await authxi.handleBackchannelLogout({ logout_token: token });
            expect(result.status).toBe(400);
            expect(JSON.parse(result.body)).toMatchObject({ error: 'invalid_request' });
            expect(await authxi.isSessionEnded('ses_1')).toBe(false);
        });
    }

    it('refuses a replayed jti', async () => {
        const token = await logoutToken({ jti: 'jti_once' });
        expect((await authxi.handleBackchannelLogout(new URLSearchParams({ logout_token: token }))).status).toBe(200);
        const again = await authxi.handleBackchannelLogout(new URLSearchParams({ logout_token: token }));
        expect(again.status).toBe(400);
        expect(again.error?.message).toMatch(/already used/);

        const fresh = await logoutToken({ jti: 'jti_twice' });
        await authxi.verifyLogoutToken(fresh);
        await expect(authxi.verifyLogoutToken(fresh)).rejects.toMatchObject({ code: 'invalid_token' });
    });

    it('answers 400 when logout_token is missing', async () => {
        for (const body of ['', 'other=1', null, {}]) {
            const result = await authxi.handleBackchannelLogout(body);
            expect(result.status).toBe(400);
            expect(result.error?.code).toBe('invalid_request');
        }
    });

    it('never accepts a logout token as an ID token', async () => {
        await expect(authxi.verifyIdToken(await logoutToken())).rejects.toMatchObject({ code: 'invalid_token' });
    });

    it('uses a custom store and remembers a jti until the token expires', async () => {
        const calls: string[] = [];
        const memory = memoryEndedSessionStore();
        const server = createAuthxiServer({
            ...authxi.options,
            endedSessionTtlSec: 3600,
            endedSessionStore: {
                markEnded: async (sid, ttl) => {
                    calls.push(`ended ${sid} ${ttl}`);
                    memory.markEnded(sid, ttl);
                },
                isEnded: async (sid) => memory.isEnded(sid),
                rememberJti: async (jti, ttl) => {
                    calls.push(`jti ${jti} ${ttl}`);

                    return memory.rememberJti(jti, ttl);
                },
            },
        });
        expect((await server.handleBackchannelLogout(`logout_token=${await logoutToken({ jti: 'j_store' })}`)).status).toBe(200);
        expect(calls[0]).toBe('ended ses_1 3600');
        expect(calls[1]).toMatch(/^jti j_store 1[78]\d$/);
        expect(await server.isSessionEnded('ses_1')).toBe(true);
    });

    it('lets a retry succeed when the store failed', async () => {
        const memory = memoryEndedSessionStore();
        let fail = true;
        const server = createAuthxiServer({
            ...authxi.options,
            endedSessionStore: {
                ...memory,
                markEnded: (sid, ttl) => {
                    if (fail) {
                        throw new Error('store down');
                    }
                    memory.markEnded(sid, ttl);
                },
            },
        });
        const body = `logout_token=${await logoutToken()}`;
        await expect(server.handleBackchannelLogout(body)).rejects.toThrow('store down');
        fail = false;
        expect((await server.handleBackchannelLogout(body)).status).toBe(200);
        expect(await server.isSessionEnded('ses_1')).toBe(true);
    });

    it('carries sid from the ID token to the sign-in result', async () => {
        clearCaches();
        const issuer = stubIssuer({ claims: { sid: 'ses_7' } });
        const server = createAuthxiServer({ ...authxi.options, fetch: issuer.fetch });
        const { url, cookie } = await server.createLoginRedirect();
        const result = await server.handleCallback({ url: issuer.authorize(url), cookieHeader: cookieHeaderFrom(cookie.header) });
        expect(result.sid).toBe('ses_7');
    });
});

describe('memoryEndedSessionStore', () => {
    it('forgets entries after their ttl', () => {
        vi.useFakeTimers({ toFake: ['Date'] });
        try {
            const store = memoryEndedSessionStore();
            store.markEnded('ses_1', 60);
            expect(store.rememberJti('j1', 10)).toBe(true);
            expect(store.rememberJti('j1', 10)).toBe(false);
            vi.setSystemTime(Date.now() + 11_000);
            expect(store.rememberJti('j1', 10)).toBe(true);
            expect(store.isEnded('ses_1')).toBe(true);
            vi.setSystemTime(Date.now() + 60_000);
            expect(store.isEnded('ses_1')).toBe(false);
        } finally {
            vi.useRealTimers();
        }
    });
});

describe('backchannelLogout handler', () => {
    let authxi: AuthxiServer;

    beforeEach(() => {
        clearCaches();
        authxi = createAuthxiServer({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            redirectUri: REDIRECT_URI,
            cookieSecret: COOKIE_SECRET,
            fetch: stubIssuer().fetch,
        });
    });

    it('reads the urlencoded body from the stream and answers 200', async () => {
        const logouts: LogoutToken[] = [];
        const handler = backchannelLogout(authxi, { onLogout: (logout) => void logouts.push(logout) });
        const res = new FakeResponse();
        await handler(postRequest(`logout_token=${encodeURIComponent(await logoutToken({ jti: 'j_stream' }))}`), res);
        expect(res.statusCode).toBe(200);
        expect(res.getHeader('cache-control')).toBe('no-store');
        expect(res.body).toBe('');
        expect(logouts).toEqual([{ sid: 'ses_1', sub: 'usr_42', jti: 'j_stream' }]);
        expect(await authxi.isSessionEnded('ses_1')).toBe(true);
    });

    it('uses a body a parser already read', async () => {
        const res = new FakeResponse();
        const token = await logoutToken();
        await backchannelLogout(authxi)({ method: 'POST', url: '/x', headers: {}, body: { logout_token: token } }, res);
        expect(res.statusCode).toBe(200);
    });

    it('answers 400 with a JSON error for an invalid token or an empty body', async () => {
        const handler = backchannelLogout(authxi);
        const bad = new FakeResponse();
        await handler(postRequest(`logout_token=${await logoutToken({ aud: 'app_other' })}`), bad);
        expect(bad.statusCode).toBe(400);
        expect(bad.getHeader('content-type')).toBe('application/json');
        expect(JSON.parse(bad.body!)).toMatchObject({ error: 'invalid_request' });

        const empty = new FakeResponse();
        await handler(postRequest(''), empty);
        expect(empty.statusCode).toBe(400);

        const huge = new FakeResponse();
        await handler(postRequest(`logout_token=${'a'.repeat(70_000)}`), huge);
        expect(huge.statusCode).toBe(400);
        expect(await authxi.isSessionEnded('ses_1')).toBe(false);
    });

    it('hands an unreachable issuer to next() so authxi retries', async () => {
        clearCaches();
        const broken = createAuthxiServer({ ...authxi.options, fetch: async () => new Response('down', { status: 503 }) });
        const next = vi.fn();
        await backchannelLogout(broken)(postRequest(`logout_token=${await logoutToken()}`), new FakeResponse(), next);
        expect(next).toHaveBeenCalledWith(expect.objectContaining({ code: 'discovery_failed' }));

        const res = new FakeResponse();
        await backchannelLogout(broken)(postRequest(`logout_token=${await logoutToken()}`), res);
        expect(res.statusCode).toBe(500);
    });

    it('is served by expressAuthxi at POST /auth/backchannel-logout', async () => {
        const logouts: LogoutToken[] = [];
        const mw = expressAuthxi(authxi, { onSignIn: () => {}, onBackchannelLogout: (logout) => void logouts.push(logout) });
        const next = vi.fn();
        const res = new FakeResponse();
        await mw(postRequest(`logout_token=${await logoutToken({ sid: 'ses_mw' })}`), res, next);
        expect(res.statusCode).toBe(200);
        expect(next).not.toHaveBeenCalled();
        expect(logouts[0].sid).toBe('ses_mw');
        expect(await authxi.isSessionEnded('ses_mw')).toBe(true);

        // GET on that path, and POST elsewhere, pass through.
        await mw({ method: 'GET', url: '/auth/backchannel-logout', headers: {} }, new FakeResponse(), next);
        await mw(postRequest('logout_token=x', '/other'), new FakeResponse(), next);
        expect(next).toHaveBeenCalledTimes(2);

        const custom = expressAuthxi(authxi, { onSignIn: () => {}, backchannelLogoutPath: '/hooks/logout' });
        const customRes = new FakeResponse();
        await custom(postRequest(`logout_token=${await logoutToken({ sid: 'ses_custom' })}`, '/hooks/logout'), customRes);
        expect(customRes.statusCode).toBe(200);
        expect(await authxi.isSessionEnded('ses_custom')).toBe(true);
    });
});
