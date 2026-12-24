import { bytesToBase64url, pkceChallenge, stringToBase64url } from '@authxi/js';

export const ISSUER = 'https://acme.authxi.test';
export const CLIENT_ID = 'app_web';
export const CLIENT_SECRET = 'sec_ünïcode:and spaces';
export const REDIRECT_URI = 'https://app.acme.test/auth/callback';
export const COOKIE_SECRET = 'test-cookie-secret-test-cookie-secret';

const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
);
const publicJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;

/** Signs with the issuer's key (kid "k1"), or with `privateKey` to forge a signature. */
export async function signJwt(
    claims: Record<string, unknown>,
    header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT', kid: 'k1' },
    privateKey: CryptoKey = pair.privateKey,
): Promise<string> {
    const head = stringToBase64url(JSON.stringify(header));
    const body = stringToBase64url(JSON.stringify(claims));
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, new TextEncoder().encode(`${head}.${body}`));

    return `${head}.${body}.${bytesToBase64url(new Uint8Array(signature))}`;
}

export function signIdToken(claims: Record<string, unknown>): Promise<string> {
    return signJwt(claims);
}

function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

interface Pending {
    challenge: string;
    method: string;
    nonce: string;
    redirectUri: string;
}

/**
 * A stub authxi: discovery, JWKS and a /token endpoint that requires client_secret_basic and checks the
 * code_verifier against the code_challenge of the /authorize request. `authorize()` plays the browser trip.
 */
export function stubIssuer(options: { confidential?: boolean; claims?: Record<string, unknown> } = {}) {
    const confidential = options.confidential ?? true;
    const codes = new Map<string, Pending>();
    const tokenRequests: { headers: Headers; body: URLSearchParams }[] = [];

    const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === `${ISSUER}/.well-known/openid-configuration`) {
            return json({
                issuer: ISSUER,
                authorization_endpoint: `${ISSUER}/authorize`,
                token_endpoint: `${ISSUER}/token`,
                jwks_uri: `${ISSUER}/.well-known/jwks.json`,
                end_session_endpoint: `${ISSUER}/logout`,
            });
        }
        if (url === `${ISSUER}/.well-known/jwks.json`) {
            return json({ keys: [{ kty: 'RSA', n: publicJwk.n, e: publicJwk.e, kid: 'k1', alg: 'RS256', use: 'sig' }] });
        }
        if (url === `${ISSUER}/token` && init?.method === 'POST') {
            const headers = new Headers(init.headers);
            const body = new URLSearchParams(String(init.body));
            tokenRequests.push({ headers, body });

            let clientId = body.get('client_id');
            if (confidential) {
                const auth = headers.get('authorization') ?? '';
                const [id, secret] = Buffer.from(auth.replace(/^Basic /, ''), 'base64')
                    .toString()
                    .split(':')
                    .map((part) => decodeURIComponent(part.replace(/\+/g, ' ')));
                if (!auth.startsWith('Basic ') || id !== CLIENT_ID || secret !== CLIENT_SECRET) {
                    return json({ error: 'invalid_client', error_description: 'Client authentication failed.' }, 401);
                }
                clientId = id;
            }
            const pending = codes.get(body.get('code') ?? '');
            codes.delete(body.get('code') ?? '');
            if (
                !pending ||
                clientId !== CLIENT_ID ||
                body.get('redirect_uri') !== pending.redirectUri ||
                body.get('grant_type') !== 'authorization_code'
            ) {
                return json({ error: 'invalid_grant', error_description: 'The code is invalid or expired.' }, 400);
            }
            if (pending.method !== 'S256' || (await pkceChallenge(body.get('code_verifier') ?? '')) !== pending.challenge) {
                return json({ error: 'invalid_grant', error_description: 'PKCE verification failed.' }, 400);
            }
            const now = Math.floor(Date.now() / 1000);
            const idToken = await signIdToken({
                iss: ISSUER,
                sub: 'usr_42',
                aud: CLIENT_ID,
                iat: now,
                exp: now + 300,
                nonce: pending.nonce,
                email: 'sam@acme.test',
                email_verified: true,
                name: 'Sam Rivera',
                idp: 'google',
                ...options.claims,
            });

            return json({ id_token: idToken, access_token: 'at_42', token_type: 'Bearer', expires_in: 3600 });
        }

        return json({ error: 'not_found' }, 404);
    };

    /** What authxi + Google do between /authorize and the callback: returns the callback URL (path + query). */
    const authorize = (authorizeUrl: string, code = 'code-1') => {
        const p = new URL(authorizeUrl).searchParams;
        codes.set(code, {
            challenge: p.get('code_challenge')!,
            method: p.get('code_challenge_method')!,
            nonce: p.get('nonce')!,
            redirectUri: p.get('redirect_uri')!,
        });
        const back = new URL(p.get('redirect_uri')!);
        back.searchParams.set('code', code);
        back.searchParams.set('state', p.get('state')!);

        return back.pathname + back.search;
    };

    return { fetch, authorize, tokenRequests };
}

/** The `Cookie` request header a browser would send back for a Set-Cookie header. */
export function cookieHeaderFrom(setCookie: string): string {
    return setCookie.split(';')[0];
}
