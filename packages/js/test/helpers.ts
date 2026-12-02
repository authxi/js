import { stringToBase64url, bytesToBase64url } from '../src/encoding.js';
import type { Jwk } from '../src/discovery.js';

export const ISSUER = 'https://acme.authxi.test';
export const CLIENT_ID = 'app_test';

export interface TestKey {
    kid: string;
    privateKey: CryptoKey;
    jwk: Jwk;
}

export async function generateKey(kid: string): Promise<TestKey> {
    const pair = await crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true,
        ['sign', 'verify'],
    );
    const exported = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;

    return { kid, privateKey: pair.privateKey, jwk: { kty: 'RSA', n: exported.n, e: exported.e, kid, alg: 'RS256', use: 'sig' } };
}

export async function signJwt(key: TestKey, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
    const head = stringToBase64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: key.kid, ...header }));
    const body = stringToBase64url(JSON.stringify(claims));
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.privateKey, new TextEncoder().encode(`${head}.${body}`));

    return `${head}.${body}.${bytesToBase64url(new Uint8Array(signature))}`;
}

export function baseClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);

    return {
        iss: ISSUER,
        sub: 'usr_123',
        aud: CLIENT_ID,
        iat: now,
        exp: now + 300,
        nonce: 'n-1',
        email: 'jordan@acme.test',
        email_verified: true,
        name: 'Jordan Lee',
        idp: 'google',
        ...overrides,
    };
}

export function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

/** A stub issuer serving discovery and JWKS; `keys` can be swapped to simulate rotation. Counts JWKS reads. */
export function stubIssuer(initialKeys: Jwk[]) {
    const state = { keys: initialKeys, jwksFetches: 0, discoveryFetches: 0 };
    const fetch = async (input: string | URL | Request): Promise<Response> => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === `${ISSUER}/.well-known/openid-configuration`) {
            state.discoveryFetches++;

            return json({
                issuer: ISSUER,
                authorization_endpoint: `${ISSUER}/authorize`,
                token_endpoint: `${ISSUER}/token`,
                jwks_uri: `${ISSUER}/.well-known/jwks.json`,
                end_session_endpoint: `${ISSUER}/logout`,
            });
        }
        if (url === `${ISSUER}/.well-known/jwks.json`) {
            state.jwksFetches++;

            return json({ keys: state.keys });
        }

        return json({ error: 'not_found' }, 404);
    };

    return { state, fetch };
}
