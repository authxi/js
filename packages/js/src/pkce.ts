import { bytesToBase64url, randomString } from './encoding.js';

/** RFC 7636: a 43-character verifier and its S256 challenge. */
export async function createPkce(): Promise<{ verifier: string; challenge: string; method: 'S256' }> {
    const verifier = randomString(32);

    return { verifier, challenge: await pkceChallenge(verifier), method: 'S256' };
}

/** S256 challenge for a PKCE verifier. */
export async function pkceChallenge(verifier: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));

    return bytesToBase64url(new Uint8Array(digest));
}
