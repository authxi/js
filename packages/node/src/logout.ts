import { AuthxiError, base64urlToString, verifyIdToken } from '@authxi/js';
import type { VerifyOptions } from '@authxi/js';

/**
 * Where ended authxi sessions and used logout token IDs are kept. The default lives in memory, so each process has its
 * own: with more than one instance, pass a shared store (Redis, your database).
 */
export interface EndedSessionStore {
    /** Records that the authxi session `sid` ended. Keep it for `ttlSec` seconds. */
    markEnded(sid: string, ttlSec: number): void | Promise<void>;
    isEnded(sid: string): boolean | Promise<boolean>;
    /** Records a logout token's `jti` for `ttlSec` seconds. Returns false when it was already recorded (a replay). */
    rememberJti(jti: string, ttlSec: number): boolean | Promise<boolean>;
}

/** A verified logout token. authxi always sends `sid`; `sub` is the authxi user id. */
export interface LogoutToken {
    sid: string | null;
    sub: string | null;
    jti: string;
}

/** What to answer authxi with. `logout` is set when the token was accepted, `error` when it was refused. */
export interface BackchannelLogoutResponse {
    status: 200 | 400;
    headers: Record<string, string>;
    body: string;
    logout: LogoutToken | null;
    error: AuthxiError | null;
}

/** Body of the back-channel logout POST: the raw urlencoded string, or one a body parser already parsed. */
export type BackchannelLogoutBody = string | URLSearchParams | Record<string, unknown> | null | undefined;

const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
const CLOCK_TOLERANCE_SEC = 60;

/** In-memory `EndedSessionStore` with expiry. For one process only. */
export function memoryEndedSessionStore(): EndedSessionStore {
    const entries = new Map<string, number>();
    let nextSweep = 0;
    const live = (key: string) => {
        const expires = entries.get(key);
        if (expires === undefined) {
            return false;
        }
        if (expires <= Date.now()) {
            entries.delete(key);

            return false;
        }

        return true;
    };
    const set = (key: string, ttlSec: number) => {
        const now = Date.now();
        if (now >= nextSweep) {
            for (const [k, expires] of entries) {
                if (expires <= now) {
                    entries.delete(k);
                }
            }
            nextSweep = now + 60_000;
        }
        entries.set(key, now + Math.max(1, ttlSec) * 1000);
    };

    return {
        markEnded(sid, ttlSec) {
            set(`sid:${sid}`, ttlSec);
        },
        isEnded(sid) {
            return live(`sid:${sid}`);
        },
        rememberJti(jti, ttlSec) {
            if (live(`jti:${jti}`)) {
                return false;
            }
            set(`jti:${jti}`, ttlSec);

            return true;
        },
    };
}

/**
 * Checks a logout token as OpenID Connect Back-Channel Logout 1.0 section 2.6 asks, except the `jti` replay check.
 * Returns the token and how long its `jti` must be remembered.
 */
export async function checkLogoutToken(
    token: string,
    options: Omit<VerifyOptions, 'nonce' | 'maxAgeSec'>,
): Promise<{ logout: LogoutToken; jtiTtlSec: number }> {
    let header: { typ?: unknown };
    try {
        header = JSON.parse(base64urlToString(token.split('.')[0] ?? '')) as { typ?: unknown };
    } catch {
        throw invalid('The logout token is not a JWT.');
    }
    // Same keys, issuer and audience as an ID token.
    const claims = await verifyIdToken(token, { ...options, clockToleranceSec: CLOCK_TOLERANCE_SEC }).catch((e: unknown) => {
        throw e instanceof AuthxiError && e.code === 'invalid_token' ? invalid(e.message.replace(/\bID token\b/g, 'logout token')) : e;
    });

    if (header.typ !== undefined && String(header.typ).toLowerCase() !== 'logout+jwt') {
        throw invalid(`The logout token has typ ${String(header.typ)}, expected logout+jwt.`);
    }
    const events = claims.events as Record<string, unknown> | undefined;
    const event = isObject(events) ? events[LOGOUT_EVENT] : undefined;
    if (!isObject(event)) {
        throw invalid('The logout token has no back-channel logout event.');
    }
    // A nonce would make it usable as an ID token (spec section 2.4).
    if (claims.nonce !== undefined) {
        throw invalid('The logout token must not contain a nonce.');
    }
    const sid = nonEmpty(claims.sid);
    const sub = nonEmpty(claims.sub);
    if (!sid && !sub) {
        throw invalid('The logout token has neither sid nor sub.');
    }
    const jti = nonEmpty(claims.jti);
    if (!jti) {
        throw invalid('The logout token has no jti.');
    }
    const jtiTtlSec = Math.max(1, claims.exp + CLOCK_TOLERANCE_SEC - Math.floor(Date.now() / 1000));

    return { logout: { sid, sub, jti }, jtiTtlSec };
}

/** Reads `logout_token` from the POST body. Throws `invalid_request` when it is missing. */
export function readLogoutToken(body: BackchannelLogoutBody): string {
    let value: unknown;
    if (typeof body === 'string') {
        value = new URLSearchParams(body).get('logout_token');
    } else if (body instanceof URLSearchParams) {
        value = body.get('logout_token');
    } else if (isObject(body)) {
        value = body.logout_token;
    }
    if (typeof value !== 'string' || !value) {
        throw new AuthxiError('invalid_request', 'The request has no logout_token.');
    }

    return value;
}

export function logoutResponse(error: AuthxiError | null, logout: LogoutToken | null): BackchannelLogoutResponse {
    // Spec section 2.8: no caching of the answer.
    const headers: Record<string, string> = { 'cache-control': 'no-store' };
    if (!error) {
        return { status: 200, headers, body: '', logout, error: null };
    }
    headers['content-type'] = 'application/json';
    const body = JSON.stringify({ error: 'invalid_request', error_description: error.message });

    return { status: 400, headers, body, logout: null, error };
}

function isObject(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmpty(value: unknown): string | null {
    return typeof value === 'string' && value ? value : null;
}

function invalid(message: string): AuthxiError {
    return new AuthxiError('invalid_token', message);
}
