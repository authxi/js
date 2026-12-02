import { beforeEach, describe, expect, it } from 'vitest';
import { AuthxiError, clearCaches, createAuthxi, pkceChallenge, verifiedWithin } from '../src/index.js';
import type { AuthxiClient, IdTokenClaims } from '../src/index.js';
import { baseClaims, CLIENT_ID, generateKey, ISSUER, json, signJwt, stubIssuer } from './helpers.js';

const key = await generateKey('k1');
const REDIRECT = 'https://app.acme.test/auth/callback';

interface Issued {
    challenge: string;
    nonce: string;
    redirectUri: string;
}

/** Discovery + JWKS from the stub issuer, plus a /token that checks the PKCE verifier against the authorize request. */
function tokenIssuer() {
    const base = stubIssuer([key.jwk]);
    const codes = new Map<string, Issued>();
    const tokenRequests: URLSearchParams[] = [];

    const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url !== `${ISSUER}/token`) {
            return base.fetch(input);
        }
        const body = new URLSearchParams(String(init?.body));
        tokenRequests.push(body);
        const issued = codes.get(body.get('code') ?? '');
        codes.delete(body.get('code') ?? '');
        if (!issued || issued.redirectUri !== body.get('redirect_uri') || body.get('client_id') !== CLIENT_ID) {
            return json({ error: 'invalid_grant', error_description: 'Unknown code.' }, 400);
        }
        if ((await pkceChallenge(body.get('code_verifier') ?? '')) !== issued.challenge) {
            return json({ error: 'invalid_grant', error_description: 'PKCE verification failed.' }, 400);
        }

        return json({ id_token: await signJwt(key, baseClaims({ nonce: issued.nonce })), token_type: 'Bearer', access_token: 'at_1' });
    };

    /** What authxi does on /authorize: remember the request, send back a code. */
    const authorize = (authorizeUrl: string, code = 'code-1') => {
        const params = new URL(authorizeUrl).searchParams;
        codes.set(code, {
            challenge: params.get('code_challenge')!,
            nonce: params.get('nonce')!,
            redirectUri: params.get('redirect_uri')!,
        });

        return `${params.get('redirect_uri')}?code=${code}&state=${params.get('state')}`;
    };

    return { fetch, authorize, tokenRequests };
}

describe('AuthxiClient (browser client, no DOM)', () => {
    let issuer: ReturnType<typeof tokenIssuer>;
    let navigations: string[];
    let client: AuthxiClient;

    beforeEach(() => {
        clearCaches();
        issuer = tokenIssuer();
        navigations = [];
        client = createAuthxi({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            redirectUri: REDIRECT,
            postLogoutRedirectUri: 'https://app.acme.test/',
            storage: 'memory',
            fetch: issuer.fetch,
            navigate: (url) => navigations.push(url),
        });
    });

    it('builds the /authorize URL with PKCE S256, state and nonce', async () => {
        const url = new URL(
            await client.buildLoginUrl({ returnTo: '/billing/invoices?tab=due', prompt: 'select_account', loginHint: 'jordan@acme.test' }),
        );
        expect(url.origin + url.pathname).toBe(`${ISSUER}/authorize`);
        const p = url.searchParams;
        expect(p.get('response_type')).toBe('code');
        expect(p.get('client_id')).toBe(CLIENT_ID);
        expect(p.get('redirect_uri')).toBe(REDIRECT);
        expect(p.get('scope')).toBe('openid email profile');
        expect(p.get('code_challenge_method')).toBe('S256');
        expect(p.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(p.get('state')).toMatch(/^[A-Za-z0-9_-]{32}$/);
        expect(p.get('nonce')).toMatch(/^[A-Za-z0-9_-]{32}$/);
        expect(p.get('state')).not.toBe(p.get('nonce'));
        expect(p.get('prompt')).toBe('select_account');
        expect(p.get('login_hint')).toBe('jordan@acme.test');
        // returnTo travels in the client's own storage, never in the URL sent to authxi.
        expect(url.toString()).not.toContain('billing');
    });

    it('login() navigates to authxi and works without `location` (defaults returnTo to "/")', async () => {
        expect(typeof location).toBe('undefined');
        await client.login();
        expect(navigations).toHaveLength(1);
        const result = await client.handleRedirect(issuer.authorize(navigations[0]));
        expect(result.returnTo).toBe('/');
    });

    it('rejects an unsafe returnTo', async () => {
        await expect(client.buildLoginUrl({ returnTo: 'https://evil.example/' })).rejects.toMatchObject({ code: 'invalid_return_to' });
        await expect(client.buildLoginUrl({ returnTo: '//evil.example/' })).rejects.toMatchObject({ code: 'invalid_return_to' });
    });

    it('handles the callback: exchanges the code with the verifier and returns returnTo', async () => {
        const callback = issuer.authorize(await client.buildLoginUrl({ returnTo: '/billing/invoices?tab=due' }));
        expect(client.isCallback(callback)).toBe(true);
        const seen: unknown[] = [];
        client.onChange((s) => seen.push(s?.user.id ?? null));

        const result = await client.handleRedirect(callback);
        expect(result.returnTo).toBe('/billing/invoices?tab=due');
        expect(result.user).toMatchObject({
            id: 'usr_123',
            email: 'jordan@acme.test',
            name: 'Jordan Lee',
            emailVerified: true,
            provider: 'google',
        });
        expect(client.isAuthenticated()).toBe(true);
        expect(client.getUser()?.id).toBe('usr_123');
        expect(seen).toEqual(['usr_123']);
        expect(issuer.tokenRequests[0].get('grant_type')).toBe('authorization_code');

        // The transaction is single-use.
        await expect(client.handleRedirect(callback)).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('surfaces an error callback as AuthxiError with the description', async () => {
        const state = new URL(await client.buildLoginUrl()).searchParams.get('state')!;
        const error = await client
            .handleRedirect(
                `${REDIRECT}?error=access_denied&error_description=${encodeURIComponent('Only x9trader.com accounts.')}&state=${state}`,
            )
            .catch((e: unknown) => e);
        expect(error).toBeInstanceOf(AuthxiError);
        expect(error).toMatchObject({ code: 'access_denied', description: 'Only x9trader.com accounts.' });
        expect(client.isAuthenticated()).toBe(false);
    });

    it('asks for a step-up check with a reason and max age', async () => {
        const p = new URL(await client.buildLoginUrl({ stepUp: true, reason: 'Pay invoice INV-1042', maxAge: 300 })).searchParams;
        expect(p.get('acr_values')).toBe('mfa');
        expect(p.get('reason')).toBe('Pay invoice INV-1042');
        expect(p.get('max_age')).toBe('300');
        expect(new URL(await client.buildLoginUrl()).searchParams.has('acr_values')).toBe(false);
    });

    it('keeps returnTo on an error callback so a cancelled step-up can go back', async () => {
        const url = new URL(await client.buildLoginUrl({ returnTo: '/billing/invoices', stepUp: true }));
        const state = url.searchParams.get('state');
        const error = await client.handleRedirect(`${REDIRECT}?error=access_denied&state=${state}`).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(AuthxiError);
        expect((error as AuthxiError).returnTo).toBe('/billing/invoices');
    });

    it('rejects a callback whose state this client never issued', async () => {
        await client.buildLoginUrl();
        await expect(client.handleRedirect(`${REDIRECT}?code=code-1&state=forged`)).rejects.toMatchObject({ code: 'state_mismatch' });
        await expect(client.handleRedirect(`${REDIRECT}?foo=bar`)).rejects.toMatchObject({ code: 'not_a_callback' });
    });

    it('surfaces a refused code exchange', async () => {
        const state = new URL(await client.buildLoginUrl()).searchParams.get('state')!;
        await expect(client.handleRedirect(`${REDIRECT}?code=never-issued&state=${state}`)).rejects.toMatchObject({
            code: 'invalid_grant',
        });
    });

    it('logout() ends the app session and goes to end_session_endpoint with id_token_hint', async () => {
        const { idToken } = await client.handleRedirect(issuer.authorize(await client.buildLoginUrl()));
        await client.logout();
        expect(client.isAuthenticated()).toBe(false);
        const url = new URL(navigations.at(-1)!);
        expect(url.origin + url.pathname).toBe(`${ISSUER}/logout`);
        expect(url.searchParams.get('client_id')).toBe(CLIENT_ID);
        expect(url.searchParams.get('post_logout_redirect_uri')).toBe('https://app.acme.test/');
        expect(url.searchParams.get('id_token_hint')).toBe(idToken);
    });
});

describe('verifiedWithin', () => {
    const now = 1_800_000_000_000;
    const claims = (extra: Record<string, unknown> = {}) => ({ ...baseClaims(), ...extra }) as unknown as IdTokenClaims;
    it('is true only for a recent check', () => {
        expect(verifiedWithin(claims({ mfa_time: now / 1000 - 60 }), 300, now)).toBe(true);
        expect(verifiedWithin(claims({ mfa_time: now / 1000 - 600 }), 300, now)).toBe(false);
        expect(verifiedWithin(claims(), 300, now)).toBe(false);
        expect(verifiedWithin(null, 300, now)).toBe(false);
    });
});
