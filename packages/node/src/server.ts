import {
    applyStepUp,
    AuthxiError,
    createPkce,
    discover,
    normalizeIssuer,
    randomString,
    safeReturnTo,
    userFromClaims,
    verifyIdToken,
} from '@authxi/js';
import type { AuthxiUser, FetchLike, IdTokenClaims, StepUpOptions } from '@authxi/js';
import { buildSetCookie, parseCookies, signValue, unsignValue } from './cookies.js';
import type { SetCookie } from './cookies.js';
import { checkLogoutToken, logoutResponse, memoryEndedSessionStore, readLogoutToken } from './logout.js';
import type { BackchannelLogoutBody, BackchannelLogoutResponse, EndedSessionStore, LogoutToken } from './logout.js';

export interface AuthxiServerOptions {
    /** Workspace issuer URL, e.g. "https://x9trader.authxi.com". */
    issuer: string;
    /** The application's client_id from the authxi dashboard. */
    clientId: string;
    /** Application secret, sent with `client_secret_basic`. Omit for public clients (PKCE only). */
    clientSecret?: string;
    /** Callback URL registered on the application (exact match), e.g. "https://app.x9trader.com/auth/callback". */
    redirectUri: string;
    /** Registered URL authxi returns to after sign-out. Default: the redirectUri's origin + "/". */
    postLogoutRedirectUri?: string;
    /** Secret that signs the transaction cookie, at least 32 characters (`openssl rand -base64 32`). */
    cookieSecret: string;
    /** Transaction cookie name. Default "authxi_tx". */
    cookieName?: string;
    /** Default "openid email profile". */
    scope?: string;
    /** Custom fetch, e.g. for tests or a proxy. */
    fetch?: FetchLike;
    /** Mark the transaction cookie `Secure`. Default: true when redirectUri is https. */
    secureCookies?: boolean;
    /** Where back-channel logouts are recorded. Default: in memory, per process. Use a shared store with more than one instance. */
    endedSessionStore?: EndedSessionStore;
    /** How long an ended session is remembered, in seconds. At least your app session's lifetime. Default 30 days. */
    endedSessionTtlSec?: number;
}

/** `stepUp: true` asks for a fresh two-step verification check; check `verifiedWithin(claims, seconds)` on return. */
export interface LoginRedirectOptions extends StepUpOptions {
    /** Path on your origin to return to after sign-in, e.g. "/billing/invoices?tab=due". Default "/". */
    returnTo?: string;
    /** "login" or "select_account": skip an existing authxi session and show the sign-in again. "none": no UI, an error instead. */
    prompt?: 'none' | 'login' | 'select_account';
    /** Email to pre-fill on the Google sign-in. */
    loginHint?: string;
}

export interface CallbackResult {
    /** The verified user. `user.id` is stable per workspace. */
    user: AuthxiUser;
    claims: IdTokenClaims;
    /** The authxi session id (`sid` claim). Keep it in your session and check `isSessionEnded(sid)` on each request. */
    sid: string | null;
    idToken: string;
    /** Access token for /userinfo, or null when none was returned. */
    accessToken: string | null;
    /** Validated same-origin path to send the user to. */
    returnTo: string;
    /** Set this on the response to clear the transaction cookie. */
    clearCookie: SetCookie;
}

/** Error thrown by `handleCallback()`. Set `clearCookie` on the response. */
export type CallbackError = AuthxiError & { clearCookie?: SetCookie };

export interface AuthxiServer {
    readonly issuer: string;
    readonly options: Readonly<AuthxiServerOptions>;
    /** Returns the /authorize URL to redirect to and the transaction cookie to set with it. */
    createLoginRedirect(options?: LoginRedirectOptions): Promise<{ url: string; cookie: SetCookie }>;
    /** Completes sign-in on the callback and verifies the ID token. Throws a `CallbackError`. */
    handleCallback(input: { url: string; cookieHeader?: string | null }): Promise<CallbackResult>;
    /** URL that ends the authxi session (RP-initiated logout). End your own session first. */
    logoutUrl(options?: { idToken?: string; state?: string }): Promise<string>;
    /** Verifies an ID token issued to this application, e.g. one a SPA sent to your API. */
    verifyIdToken(token: string, options?: { nonce?: string; maxAgeSec?: number }): Promise<IdTokenClaims>;
    /** Verifies a back-channel logout token and records its `jti`, refusing a replay. Throws `invalid_token`. */
    verifyLogoutToken(token: string): Promise<LogoutToken>;
    /**
     * Handles authxi's back-channel logout POST: verifies the `logout_token`, marks its session ended and calls `onLogout`.
     * Returns the response to send (200, or 400 for an invalid token). Throws when the keys or the store can't be reached.
     */
    handleBackchannelLogout(
        body: BackchannelLogoutBody,
        options?: { onLogout?: (logout: LogoutToken) => void | Promise<void> },
    ): Promise<BackchannelLogoutResponse>;
    /** True when authxi ended this session (sign-out from another app, an admin revoke, ...). End your app session then. */
    isSessionEnded(sid: string | null | undefined): Promise<boolean>;
}

interface Transaction {
    state: string;
    nonce: string;
    verifier: string;
    returnTo: string;
    /** Seconds since epoch. */
    exp: number;
}

const TX_TTL_SEC = 10 * 60;
const ENDED_SESSION_TTL_SEC = 30 * 24 * 60 * 60;

/** Creates the server-side client for one application. */
export function createAuthxiServer(options: AuthxiServerOptions): AuthxiServer {
    if (!options.cookieSecret || options.cookieSecret.length < 32) {
        throw new AuthxiError('invalid_config', 'cookieSecret must be at least 32 characters (e.g. `openssl rand -base64 32`).');
    }
    if (!options.clientId) {
        throw new AuthxiError('invalid_config', 'clientId is required.');
    }
    const redirect = new URL(options.redirectUri);
    const issuer = normalizeIssuer(options.issuer);
    const cookieName = options.cookieName ?? 'authxi_tx';
    const scope = options.scope ?? 'openid email profile';
    const secure = options.secureCookies ?? redirect.protocol === 'https:';
    const fetchFn: FetchLike = options.fetch ?? ((input, init) => fetch(input, init));
    const clearCookie = () => buildSetCookie(cookieName, '', 0, secure);

    const store = options.endedSessionStore ?? memoryEndedSessionStore();
    const endedTtl = options.endedSessionTtlSec ?? ENDED_SESSION_TTL_SEC;

    const verify = async (token: string, extra: { nonce?: string; maxAgeSec?: number } = {}) => {
        const claims = await verifyIdToken(token, { issuer, audience: options.clientId, fetch: fetchFn, ...extra });
        // A logout token has the same issuer, audience and keys: never accept one as an ID token.
        if (claims.events !== undefined) {
            throw new AuthxiError('invalid_token', 'This is a logout token, not an ID token.');
        }

        return claims;
    };
    const checkLogout = (token: string) => checkLogoutToken(token, { issuer, audience: options.clientId, fetch: fetchFn });
    const replayed = () => new AuthxiError('invalid_token', 'This logout token was already used.');

    return {
        issuer,
        options,

        async createLoginRedirect(login = {}) {
            const returnTo = login.returnTo === undefined ? '/' : safeReturnTo(login.returnTo);
            if (returnTo === null) {
                throw new AuthxiError('invalid_return_to', 'returnTo must be a path on this site, like "/billing".');
            }
            const metadata = await discover(issuer, fetchFn);
            const pkce = await createPkce();
            const tx: Transaction = {
                state: randomString(24),
                nonce: randomString(24),
                verifier: pkce.verifier,
                returnTo,
                exp: Math.floor(Date.now() / 1000) + TX_TTL_SEC,
            };

            const url = new URL(metadata.authorization_endpoint);
            url.searchParams.set('response_type', 'code');
            url.searchParams.set('client_id', options.clientId);
            url.searchParams.set('redirect_uri', options.redirectUri);
            url.searchParams.set('scope', scope);
            url.searchParams.set('state', tx.state);
            url.searchParams.set('nonce', tx.nonce);
            url.searchParams.set('code_challenge', pkce.challenge);
            url.searchParams.set('code_challenge_method', pkce.method);
            if (login.prompt) {
                url.searchParams.set('prompt', login.prompt);
            }
            if (login.loginHint) {
                url.searchParams.set('login_hint', login.loginHint);
            }
            applyStepUp(url, login);

            return { url: url.toString(), cookie: buildSetCookie(cookieName, signValue(tx, options.cookieSecret), TX_TTL_SEC, secure) };
        },

        async handleCallback({ url, cookieHeader }) {
            const fail = (code: string, message?: string, description: string | null = null): CallbackError =>
                Object.assign(new AuthxiError(code, message, description), { clearCookie: clearCookie() });

            const params = new URL(url, options.redirectUri).searchParams;
            const state = params.get('state');
            const code = params.get('code');
            const error = params.get('error');
            if (!state || (!code && !error)) {
                throw fail('not_a_callback', 'This request was not sent by authxi.');
            }

            const raw = parseCookies(cookieHeader)[cookieName];
            // The signed cookie binds the callback to the browser that started sign-in (CSRF).
            const tx = raw ? unsignValue<Transaction>(raw, options.cookieSecret) : null;
            if (!tx) {
                throw fail('state_mismatch', 'This sign-in was not started in this browser (or its cookie was changed). Sign in again.');
            }
            if (typeof tx.exp !== 'number' || tx.exp < Math.floor(Date.now() / 1000)) {
                throw fail('state_mismatch', 'This sign-in took too long and expired. Sign in again.');
            }
            if (tx.state !== state) {
                throw fail('state_mismatch', 'This sign-in does not match the one started in this browser. Sign in again.');
            }
            if (error) {
                throw fail(error, undefined, params.get('error_description'));
            }

            const metadata = await discover(issuer, fetchFn);
            const body = new URLSearchParams({
                grant_type: 'authorization_code',
                code: code!,
                redirect_uri: options.redirectUri,
                code_verifier: tx.verifier,
            });
            const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
            if (options.clientSecret) {
                // RFC 6749 section 2.3.1: form-urlencode both parts, then Base64.
                const credentials = `${formEncode(options.clientId)}:${formEncode(options.clientSecret)}`;
                headers.authorization = `Basic ${Buffer.from(credentials).toString('base64')}`;
            } else {
                body.set('client_id', options.clientId);
            }

            let response: Response;
            try {
                response = await fetchFn(metadata.token_endpoint, { method: 'POST', headers, body: body.toString() });
            } catch (e) {
                throw fail('token_exchange_failed', `Couldn't reach authxi: ${(e as Error).message}`);
            }
            const tokens = (await response.json().catch(() => ({}))) as {
                id_token?: string;
                access_token?: string;
                error?: string;
                error_description?: string;
            };
            if (!response.ok || !tokens.id_token) {
                throw fail(
                    tokens.error ?? 'token_exchange_failed',
                    undefined,
                    tokens.error_description ?? `authxi answered ${response.status}.`,
                );
            }

            let claims: IdTokenClaims;
            try {
                claims = await verify(tokens.id_token, { nonce: tx.nonce });
            } catch (e) {
                throw Object.assign(e instanceof AuthxiError ? e : new AuthxiError('invalid_token', (e as Error).message), {
                    clearCookie: clearCookie(),
                });
            }

            return {
                user: userFromClaims(claims),
                claims,
                sid: typeof claims.sid === 'string' && claims.sid ? claims.sid : null,
                idToken: tokens.id_token,
                accessToken: tokens.access_token ?? null,
                returnTo: safeReturnTo(tx.returnTo) ?? '/',
                clearCookie: clearCookie(),
            };
        },

        async logoutUrl(logout = {}) {
            const metadata = await discover(issuer, fetchFn);
            if (!metadata.end_session_endpoint) {
                throw new AuthxiError('logout_not_supported', `${issuer} has no end_session_endpoint.`);
            }
            const url = new URL(metadata.end_session_endpoint);
            url.searchParams.set('client_id', options.clientId);
            url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri ?? `${redirect.origin}/`);
            if (logout.idToken) {
                url.searchParams.set('id_token_hint', logout.idToken);
            }
            if (logout.state) {
                url.searchParams.set('state', logout.state);
            }

            return url.toString();
        },

        verifyIdToken: verify,

        async verifyLogoutToken(token) {
            const { logout, jtiTtlSec } = await checkLogout(token);
            if (!(await store.rememberJti(logout.jti, jtiTtlSec))) {
                throw replayed();
            }

            return logout;
        },

        async handleBackchannelLogout(body, handler = {}) {
            let checked: Awaited<ReturnType<typeof checkLogout>>;
            try {
                checked = await checkLogout(readLogoutToken(body));
            } catch (e) {
                if (e instanceof AuthxiError && (e.code === 'invalid_token' || e.code === 'invalid_request')) {
                    return logoutResponse(e, null);
                }
                throw e;
            }
            const { logout, jtiTtlSec } = checked;
            // The jti is recorded last, so a failure before it leaves authxi's retry free to succeed.
            if (logout.sid) {
                await store.markEnded(logout.sid, endedTtl);
            }
            await handler.onLogout?.(logout);
            if (!(await store.rememberJti(logout.jti, jtiTtlSec))) {
                return logoutResponse(replayed(), null);
            }

            return logoutResponse(null, logout);
        },

        async isSessionEnded(sid) {
            return sid ? Boolean(await store.isEnded(sid)) : false;
        },
    };
}

function formEncode(value: string): string {
    return encodeURIComponent(value).replace(/%20/g, '+');
}
