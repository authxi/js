import { discover, getJwks, normalizeIssuer } from './discovery.js';
import type { FetchLike, Jwk } from './discovery.js';
import { base64urlToBytes, base64urlToString } from './encoding.js';
import { AuthxiError } from './errors.js';

/** Claims in an authxi ID token. */
export interface IdTokenClaims {
    iss: string;
    sub: string;
    aud: string | string[];
    exp: number;
    iat: number;
    auth_time?: number;
    nonce?: string;
    sid?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    given_name?: string;
    family_name?: string;
    picture?: string;
    /** Google Workspace domain of the account, when it has one. */
    hd?: string;
    /**
     * How the user signed in: ["google"], ["apple"] or, with an emailed link or code, ["email", "otp"]; then "mfa"
     * and "otp" | "hwk" | "email" | "backup" after a 2FA check.
     */
    amr?: string[];
    /** "mfa" when the session passed a two-step verification check. */
    acr?: string;
    /** When that check happened (seconds since epoch). Compare with `verifiedWithin()` before sensitive actions. */
    mfa_time?: number;
    /** How the session started: "google", "email" or "apple". */
    idp?: string;
    app_metadata?: Record<string, unknown>;
    [claim: string]: unknown;
}

/** The ID token's profile claims, camelCased. `id` is the token's `sub`, stable per workspace. */
export interface AuthxiUser {
    id: string;
    email: string | null;
    emailVerified: boolean;
    name: string | null;
    givenName: string | null;
    familyName: string | null;
    picture: string | null;
    /** Google Workspace domain ("x9trader.com"), or null for a personal Gmail account. */
    hostedDomain: string | null;
    /** How the session started: "google", "email" or "apple" (the `idp` claim). */
    provider: string;
    appMetadata: Record<string, unknown>;
}

/** Maps ID token claims to an `AuthxiUser`. */
export function userFromClaims(claims: IdTokenClaims): AuthxiUser {
    return {
        id: claims.sub,
        email: claims.email ?? null,
        emailVerified: claims.email_verified === true,
        name: claims.name ?? null,
        givenName: claims.given_name ?? null,
        familyName: claims.family_name ?? null,
        picture: claims.picture ?? null,
        hostedDomain: claims.hd ?? null,
        provider: claims.idp ?? 'google',
        appMetadata: claims.app_metadata ?? {},
    };
}

export interface VerifyOptions {
    issuer: string;
    /** Your client_id; the token's `aud` must contain it. */
    audience: string;
    /** Nonce sent to /authorize; checked when given. */
    nonce?: string;
    /** Clock skew tolerated on exp and iat, in seconds. Default 60. */
    clockToleranceSec?: number;
    /** Maximum age of the sign-in (`auth_time`), in seconds. */
    maxAgeSec?: number;
    /** Custom fetch for discovery and JWKS. */
    fetch?: FetchLike;
    /** Skip discovery and use these keys (tests, or a pinned key set). */
    jwks?: Jwk[];
    /** Current time in seconds (for tests). */
    now?: number;
}

interface JoseHeader {
    alg: string;
    kid?: string;
    typ?: string;
}

const ALGORITHMS: Record<
    string,
    { import: RsaHashedImportParams | EcKeyImportParams; verify: AlgorithmIdentifier | RsaPssParams | EcdsaParams }
> = {
    RS256: { import: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, verify: { name: 'RSASSA-PKCS1-v1_5' } },
    ES256: { import: { name: 'ECDSA', namedCurve: 'P-256' }, verify: { name: 'ECDSA', hash: 'SHA-256' } },
};

/** Verifies an ID token's signature and claims and returns the claims. Throws `AuthxiError` with code `invalid_token`. */
export async function verifyIdToken(token: string, options: VerifyOptions): Promise<IdTokenClaims> {
    const parts = token.split('.');
    if (parts.length !== 3) {
        throw invalid('The ID token is not a JWT.');
    }
    const [headerPart, payloadPart, signaturePart] = parts;

    let header: JoseHeader;
    let claims: IdTokenClaims;
    try {
        header = JSON.parse(base64urlToString(headerPart)) as JoseHeader;
        claims = JSON.parse(base64urlToString(payloadPart)) as IdTokenClaims;
    } catch {
        throw invalid('The ID token is not valid JSON.');
    }

    const algorithm = ALGORITHMS[header.alg];
    if (!algorithm) {
        // No "none" and no HS256: a symmetric key would let anyone holding the client secret forge tokens.
        throw invalid(`Unsupported signing algorithm: ${header.alg}.`);
    }

    const fetchFn = options.fetch ?? fetch;
    const issuer = normalizeIssuer(options.issuer);
    let keys = options.jwks;
    let jwksUri: string | null = null;
    if (!keys) {
        jwksUri = (await discover(issuer, fetchFn)).jwks_uri;
        keys = await getJwks(jwksUri, fetchFn);
    }
    let jwk = pickKey(keys, header);
    if (!jwk && jwksUri) {
        // Unknown kid: the keys may have rotated since they were cached.
        keys = await getJwks(jwksUri, fetchFn, true);
        jwk = pickKey(keys, header);
    }
    if (!jwk) {
        throw invalid('No signing key matches this token.');
    }

    const key = await crypto.subtle.importKey('jwk', jwk as JsonWebKey, algorithm.import, false, ['verify']);
    const signed = new TextEncoder().encode(`${headerPart}.${payloadPart}`);
    const ok = await crypto.subtle.verify(algorithm.verify, key, base64urlToBytes(signaturePart), signed);
    if (!ok) {
        throw invalid('The ID token signature is not valid.');
    }

    const now = options.now ?? Math.floor(Date.now() / 1000);
    const skew = options.clockToleranceSec ?? 60;
    if (normalizeIssuer(claims.iss ?? '') !== issuer) {
        throw invalid(`The token was issued by ${claims.iss}, expected ${issuer}.`);
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audiences.includes(options.audience)) {
        throw invalid('The token was issued for a different application.');
    }
    if (typeof claims.exp !== 'number' || claims.exp + skew < now) {
        throw invalid('The ID token has expired.');
    }
    if (typeof claims.iat !== 'number' || claims.iat - skew > now) {
        throw invalid('The ID token was issued in the future.');
    }
    if (options.nonce !== undefined && claims.nonce !== options.nonce) {
        throw invalid('The token nonce does not match this sign-in.');
    }
    if (options.maxAgeSec !== undefined && (typeof claims.auth_time !== 'number' || claims.auth_time + options.maxAgeSec + skew < now)) {
        throw invalid('The sign-in is too old; sign in again.');
    }

    return claims;
}

/** Reads a JWT's claims without verifying it. For display only. */
export function decodeJwt<T = IdTokenClaims>(token: string): T {
    const payload = token.split('.')[1];
    if (!payload) {
        throw invalid('Not a JWT.');
    }

    return JSON.parse(base64urlToString(payload)) as T;
}

function pickKey(keys: Jwk[], header: JoseHeader): Jwk | undefined {
    const usable = keys.filter((k) => (!k.use || k.use === 'sig') && (!k.alg || k.alg === header.alg));
    if (header.kid) {
        return usable.find((k) => k.kid === header.kid);
    }

    return usable.length === 1 ? usable[0] : undefined;
}

function invalid(message: string): AuthxiError {
    return new AuthxiError('invalid_token', message);
}
