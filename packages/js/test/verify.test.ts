import { beforeEach, describe, expect, it } from 'vitest';
import { AuthxiError, bytesToBase64url, clearCaches, stringToBase64url, verifyIdToken } from '../src/index.js';
import { baseClaims, CLIENT_ID, generateKey, ISSUER, signJwt, stubIssuer } from './helpers.js';
import type { TestKey } from './helpers.js';

const key1 = await generateKey('k1');
const key2 = await generateKey('k2');

async function expectInvalid(promise: Promise<unknown>, message?: RegExp) {
    const error = await promise.then(
        () => null,
        (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(AuthxiError);
    expect((error as AuthxiError).code).toBe('invalid_token');
    if (message) {
        expect((error as AuthxiError).message).toMatch(message);
    }
}

describe('verifyIdToken', () => {
    let issuer: ReturnType<typeof stubIssuer>;
    const verify = (token: string, extra: { nonce?: string; audience?: string } = {}) =>
        verifyIdToken(token, { issuer: ISSUER, audience: CLIENT_ID, fetch: issuer.fetch, ...extra });
    const sign = (claims: Record<string, unknown> = {}, key: TestKey = key1) => signJwt(key, baseClaims(claims));

    beforeEach(() => {
        clearCaches();
        issuer = stubIssuer([key1.jwk]);
    });

    it('accepts a valid token and returns its claims', async () => {
        const claims = await verify(await sign(), { nonce: 'n-1' });
        expect(claims.sub).toBe('usr_123');
        expect(claims.email).toBe('jordan@acme.test');
        expect(issuer.state.discoveryFetches).toBe(1);
        expect(issuer.state.jwksFetches).toBe(1);
    });

    it('accepts an issuer with a trailing slash and an aud array', async () => {
        const token = await sign({ aud: ['other', CLIENT_ID] });
        await expect(verifyIdToken(token, { issuer: `${ISSUER}/`, audience: CLIENT_ID, fetch: issuer.fetch })).resolves.toBeTruthy();
    });

    it('rejects a token from another issuer', async () => {
        await expectInvalid(verify(await sign({ iss: 'https://evil.authxi.test' })), /issued by/);
    });

    it('rejects a token for another application', async () => {
        await expectInvalid(verify(await sign({ aud: 'app_other' })), /different application/);
    });

    it('tolerates 60s of clock skew on exp, not more', async () => {
        const now = Math.floor(Date.now() / 1000);
        await expect(verify(await sign({ exp: now - 30 }))).resolves.toBeTruthy();
        await expectInvalid(verify(await sign({ exp: now - 120 })), /expired/);
    });

    it('rejects a token issued in the future', async () => {
        await expectInvalid(verify(await sign({ iat: Math.floor(Date.now() / 1000) + 600 })), /future/);
    });

    it('rejects a nonce mismatch', async () => {
        await expectInvalid(verify(await sign(), { nonce: 'n-other' }), /nonce/);
    });

    it('rejects alg "none"', async () => {
        const head = stringToBase64url(JSON.stringify({ alg: 'none', typ: 'JWT' }));
        const body = stringToBase64url(JSON.stringify(baseClaims()));
        await expectInvalid(verify(`${head}.${body}.`), /Unsupported signing algorithm: none/);
    });

    it('rejects HS256 (a symmetric key could forge tokens)', async () => {
        const head = stringToBase64url(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'k1' }));
        const body = stringToBase64url(JSON.stringify(baseClaims()));
        const hmac = await crypto.subtle.importKey('raw', new TextEncoder().encode(key1.jwk.n), { name: 'HMAC', hash: 'SHA-256' }, false, [
            'sign',
        ]);
        const mac = await crypto.subtle.sign('HMAC', hmac, new TextEncoder().encode(`${head}.${body}`));
        await expectInvalid(verify(`${head}.${body}.${bytesToBase64url(new Uint8Array(mac))}`), /Unsupported signing algorithm: HS256/);
    });

    it('rejects a tampered payload', async () => {
        const [head, , signature] = (await sign()).split('.');
        const forged = stringToBase64url(JSON.stringify(baseClaims({ sub: 'usr_admin' })));
        await expectInvalid(verify(`${head}.${forged}.${signature}`), /signature/);
    });

    it('rejects a token signed by a key the issuer does not publish', async () => {
        const stranger = await generateKey('k1');
        await expectInvalid(verify(await sign({}, stranger)), /signature/);
    });

    it('rejects something that is not a JWT', async () => {
        await expectInvalid(verify('not-a-jwt'));
    });

    it('refreshes the JWKS once for an unknown kid, then accepts the rotated key', async () => {
        await verify(await sign());
        expect(issuer.state.jwksFetches).toBe(1);

        // authxi rotates: k2 is published, the cached key set only has k1.
        issuer.state.keys = [key1.jwk, key2.jwk];
        await expect(verify(await sign({}, key2))).resolves.toMatchObject({ sub: 'usr_123' });
        expect(issuer.state.jwksFetches).toBe(2);

        // Now cached: no further reads.
        await verify(await sign({}, key2));
        expect(issuer.state.jwksFetches).toBe(2);
    });

    it('refreshes only once when the kid is still unknown', async () => {
        await verify(await sign());
        await expectInvalid(verify(await sign({}, key2)), /No signing key/);
        expect(issuer.state.jwksFetches).toBe(2);
    });
});
