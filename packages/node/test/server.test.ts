import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { clearCaches, decodeJwt, stringToBase64url } from '@authxi/js';
import { AuthxiError, createAuthxiServer, parseCookies } from '../src/index.js';
import type { AuthxiServer, CallbackError } from '../src/index.js';
import { signValue } from '../src/cookies.js';
import { CLIENT_ID, CLIENT_SECRET, COOKIE_SECRET, cookieHeaderFrom, ISSUER, REDIRECT_URI, stubIssuer } from './issuer.js';

async function failure(promise: Promise<unknown>): Promise<CallbackError> {
    const error = await promise.then(
        () => null,
        (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(AuthxiError);

    return error as CallbackError;
}

describe('createAuthxiServer', () => {
    let issuer: ReturnType<typeof stubIssuer>;
    let authxi: AuthxiServer;

    beforeEach(() => {
        clearCaches();
        issuer = stubIssuer();
        authxi = createAuthxiServer({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            postLogoutRedirectUri: 'https://app.acme.test/signed-out',
            cookieSecret: COOKIE_SECRET,
            fetch: issuer.fetch,
        });
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it('refuses a short cookieSecret', () => {
        expect(() => createAuthxiServer({ issuer: ISSUER, clientId: CLIENT_ID, redirectUri: REDIRECT_URI, cookieSecret: 'short' })).toThrow(
            /32 characters/,
        );
    });

    it('creates the login redirect and a signed, HttpOnly transaction cookie', async () => {
        const { url, cookie } = await authxi.createLoginRedirect({
            returnTo: '/billing/invoices?tab=due',
            prompt: 'login',
            loginHint: 'sam@acme.test',
        });
        const p = new URL(url).searchParams;
        expect(url.startsWith(`${ISSUER}/authorize?`)).toBe(true);
        expect(Object.fromEntries(p)).toMatchObject({
            response_type: 'code',
            client_id: CLIENT_ID,
            redirect_uri: REDIRECT_URI,
            scope: 'openid email profile',
            code_challenge_method: 'S256',
            prompt: 'login',
            login_hint: 'sam@acme.test',
        });
        expect(p.get('state')).toBeTruthy();
        expect(p.get('nonce')).toBeTruthy();
        expect(p.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(url).not.toContain('billing');

        expect(cookie.name).toBe('authxi_tx');
        expect(cookie.options).toEqual({ httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 });
        expect(cookie.header).toMatch(/^authxi_tx=[^;]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/);
        // The verifier never leaves the server except inside the signed cookie.
        expect(url).not.toContain(JSON.parse(atob(cookie.value.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))).verifier);
    });

    it('omits Secure for an http redirectUri unless secureCookies is set', async () => {
        const local = {
            issuer: ISSUER,
            clientId: CLIENT_ID,
            redirectUri: 'http://localhost:3000/cb',
            cookieSecret: COOKIE_SECRET,
            fetch: issuer.fetch,
        };
        expect((await createAuthxiServer(local).createLoginRedirect()).cookie.header).not.toContain('Secure');
        expect((await createAuthxiServer({ ...local, secureCookies: true }).createLoginRedirect()).cookie.options.secure).toBe(true);
    });

    it('adds the step-up parameters', async () => {
        const { url } = await authxi.createLoginRedirect({ returnTo: '/payouts', stepUp: true, reason: 'Withdraw $480.00' });
        const p = new URL(url).searchParams;
        expect(p.get('acr_values')).toBe('mfa');
        expect(p.get('reason')).toBe('Withdraw $480.00');
    });

    it('signs in end to end: Basic auth, PKCE, verified ID token, returnTo', async () => {
        const { url, cookie } = await authxi.createLoginRedirect({ returnTo: '/billing/invoices?tab=due' });
        const callback = issuer.authorize(url);

        const result = await authxi.handleCallback({ url: callback, cookieHeader: `theme=dark; ${cookieHeaderFrom(cookie.header)}` });
        expect(result.returnTo).toBe('/billing/invoices?tab=due');
        expect(result.user).toMatchObject({ id: 'usr_42', email: 'sam@acme.test', name: 'Sam Rivera', emailVerified: true });
        expect(result.claims.nonce).toBe(new URL(url).searchParams.get('nonce'));
        expect(result.accessToken).toBe('at_42');
        expect(decodeJwt(result.idToken).sub).toBe('usr_42');
        expect(result.clearCookie.header).toMatch(
            /^authxi_tx=; Path=\/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax; Secure$/,
        );

        const request = issuer.tokenRequests[0];
        expect(request.headers.get('authorization')).toMatch(/^Basic /);
        expect(request.body.get('client_id')).toBeNull();
        expect(request.body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    });

    it('sends client_id in the body for a public client (PKCE only)', async () => {
        clearCaches();
        const pub = stubIssuer({ confidential: false });
        const server = createAuthxiServer({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            redirectUri: REDIRECT_URI,
            cookieSecret: COOKIE_SECRET,
            fetch: pub.fetch,
        });
        const { url, cookie } = await server.createLoginRedirect();
        const result = await server.handleCallback({ url: pub.authorize(url), cookieHeader: cookieHeaderFrom(cookie.header) });
        expect(result.returnTo).toBe('/');
        expect(pub.tokenRequests[0].headers.get('authorization')).toBeNull();
        expect(pub.tokenRequests[0].body.get('client_id')).toBe(CLIENT_ID);
    });

    it('rejects an unsafe returnTo', async () => {
        for (const returnTo of ['https://evil.example/', '//evil.example', '/\\evil.example', 'javascript:alert(1)', '']) {
            await expect(authxi.createLoginRedirect({ returnTo })).rejects.toMatchObject({ code: 'invalid_return_to' });
        }
    });

    it('rejects a tampered cookie', async () => {
        const { url, cookie } = await authxi.createLoginRedirect({ returnTo: '/safe' });
        const callback = issuer.authorize(url);
        const [data, mac] = cookie.value.split('.');
        const tx = JSON.parse(Buffer.from(data, 'base64url').toString());
        const forged = `${stringToBase64url(JSON.stringify({ ...tx, returnTo: '/admin' }))}.${mac}`;

        const error = await failure(authxi.handleCallback({ url: callback, cookieHeader: `authxi_tx=${forged}` }));
        expect(error.code).toBe('state_mismatch');
        expect(error.clearCookie?.options.maxAge).toBe(0);
        expect(issuer.tokenRequests).toHaveLength(0);

        // Signed with another secret: same answer.
        const other = signValue(tx, 'another-secret-another-secret-another-secret');
        expect((await failure(authxi.handleCallback({ url: callback, cookieHeader: `authxi_tx=${other}` }))).code).toBe('state_mismatch');
        // No cookie at all (another browser).
        expect((await failure(authxi.handleCallback({ url: callback, cookieHeader: undefined }))).code).toBe('state_mismatch');
    });

    it('rejects a state that does not match the cookie', async () => {
        const first = await authxi.createLoginRedirect();
        const second = await authxi.createLoginRedirect();
        const callback = issuer.authorize(second.url);
        const error = await failure(authxi.handleCallback({ url: callback, cookieHeader: cookieHeaderFrom(first.cookie.header) }));
        expect(error.code).toBe('state_mismatch');
        expect(issuer.tokenRequests).toHaveLength(0);
    });

    it('rejects an expired transaction cookie (after 10 minutes)', async () => {
        vi.useFakeTimers({ toFake: ['Date'] });
        const { url, cookie } = await authxi.createLoginRedirect();
        const callback = issuer.authorize(url);
        vi.setSystemTime(Date.now() + 11 * 60_000);
        const error = await failure(authxi.handleCallback({ url: callback, cookieHeader: cookieHeaderFrom(cookie.header) }));
        expect(error.code).toBe('state_mismatch');
        expect(error.message).toMatch(/expired/);
    });

    it('turns an error callback into AuthxiError with the description and a clearCookie', async () => {
        const { url, cookie } = await authxi.createLoginRedirect({ returnTo: '/billing' });
        const state = new URL(url).searchParams.get('state')!;
        const callback = `/auth/callback?error=access_denied&error_description=${encodeURIComponent('Only acme.test accounts can sign in.')}&state=${state}`;
        const error = await failure(authxi.handleCallback({ url: callback, cookieHeader: cookieHeaderFrom(cookie.header) }));
        expect(error.code).toBe('access_denied');
        expect(error.description).toBe('Only acme.test accounts can sign in.');
        expect(error.clearCookie?.header).toContain('Max-Age=0');
    });

    it('rejects a request that is not a callback', async () => {
        expect((await failure(authxi.handleCallback({ url: '/auth/callback', cookieHeader: '' }))).code).toBe('not_a_callback');
    });

    it('surfaces a refused code exchange', async () => {
        const { url, cookie } = await authxi.createLoginRedirect();
        const state = new URL(url).searchParams.get('state')!;
        const error = await failure(
            authxi.handleCallback({
                url: `/auth/callback?code=never-issued&state=${state}`,
                cookieHeader: cookieHeaderFrom(cookie.header),
            }),
        );
        expect(error.code).toBe('invalid_grant');
        expect(error.clearCookie).toBeTruthy();
    });

    it('rejects an ID token issued for another application', async () => {
        clearCaches();
        const evil = stubIssuer({ claims: { aud: 'app_other' } });
        const server = createAuthxiServer({ ...authxi.options, fetch: evil.fetch });
        const { url, cookie } = await server.createLoginRedirect();
        const error = await failure(server.handleCallback({ url: evil.authorize(url), cookieHeader: cookieHeaderFrom(cookie.header) }));
        expect(error.code).toBe('invalid_token');
        expect(error.clearCookie).toBeTruthy();
    });

    it('builds the logout URL', async () => {
        const url = new URL(await authxi.logoutUrl({ idToken: 'id.tok.en', state: 'bye' }));
        expect(url.origin + url.pathname).toBe(`${ISSUER}/logout`);
        expect(Object.fromEntries(url.searchParams)).toEqual({
            client_id: CLIENT_ID,
            post_logout_redirect_uri: 'https://app.acme.test/signed-out',
            id_token_hint: 'id.tok.en',
            state: 'bye',
        });

        const fallback = createAuthxiServer({ ...authxi.options, postLogoutRedirectUri: undefined });
        expect(new URL(await fallback.logoutUrl()).searchParams.get('post_logout_redirect_uri')).toBe('https://app.acme.test/');
    });

    it('verifies ID tokens for this application', async () => {
        const { url, cookie } = await authxi.createLoginRedirect();
        const { idToken } = await authxi.handleCallback({ url: issuer.authorize(url), cookieHeader: cookieHeaderFrom(cookie.header) });
        await expect(authxi.verifyIdToken(idToken)).resolves.toMatchObject({ sub: 'usr_42' });
        await expect(authxi.verifyIdToken(idToken, { nonce: 'wrong' })).rejects.toMatchObject({ code: 'invalid_token' });
    });
});

describe('parseCookies', () => {
    it('parses a Cookie header', () => {
        expect(parseCookies('a=1; b=hello%20world; c="quoted"; a=2; junk; =x')).toEqual({ a: '1', b: 'hello world', c: 'quoted' });
        expect(parseCookies(undefined)).toEqual({});
        expect(parseCookies('bad=%E0%A4%A')).toEqual({ bad: '%E0%A4%A' });
    });
});
