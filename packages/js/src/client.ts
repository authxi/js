import { discover, normalizeIssuer } from './discovery.js';
import type { FetchLike } from './discovery.js';
import { randomString } from './encoding.js';
import { AuthxiError } from './errors.js';
import { userFromClaims, verifyIdToken } from './jwt.js';
import type { AuthxiUser, IdTokenClaims } from './jwt.js';
import { createPkce } from './pkce.js';
import { safeReturnTo } from './return-to.js';
import { applyStepUp, verifiedWithin } from './step-up.js';
import type { StepUpOptions } from './step-up.js';

export interface AuthxiOptions {
    /** Workspace issuer URL, e.g. "https://x9trader.authxi.com". */
    issuer: string;
    /** The application's client_id from the authxi dashboard. */
    clientId: string;
    /** Callback URL registered on the application (exact match), e.g. "https://app.x9trader.com/auth/callback". */
    redirectUri: string;
    /** Registered URL authxi returns to after sign-out. Default: your origin + "/". */
    postLogoutRedirectUri?: string;
    /** Default "openid email profile". */
    scope?: string;
    /** How long the app session lasts in this browser, in seconds. Default 12 hours. */
    sessionTtlSec?: number;
    /** Where the app session is kept: "local" (default, shared by tabs), "session" (this tab) or "memory". */
    storage?: 'local' | 'session' | 'memory';
    /** Custom fetch, e.g. a test stub or a proxy. */
    fetch?: FetchLike;
    /** How to navigate to authxi. Default `window.location.assign`. */
    navigate?: (url: string) => void;
}

export interface LoginOptions extends StepUpOptions {
    /** Path on your origin to return to after sign-in, e.g. "/billing/invoices?tab=due". Default: the current page. */
    returnTo?: string;
    /** "login" or "select_account": skip an existing authxi session and show the sign-in again. "none": no UI, an error instead. */
    prompt?: 'none' | 'login' | 'select_account';
    /** Email to pre-fill on the Google sign-in. */
    loginHint?: string;
}

export interface AuthxiSession {
    user: AuthxiUser;
    claims: IdTokenClaims;
    idToken: string;
    /** When this app session ends (ms since epoch). */
    expiresAt: number;
}

export interface RedirectResult extends AuthxiSession {
    /** Validated path to send the user to. */
    returnTo: string;
}

interface Transaction {
    verifier: string;
    nonce: string;
    returnTo: string;
    redirectUri: string;
    createdAt: number;
}

const TX_PREFIX = 'authxi:tx:';
const TX_TTL_MS = 10 * 60_000;

/** Browser client for one application. Create it with `createAuthxi`. */
export class AuthxiClient {
    readonly issuer: string;
    readonly options: Required<Pick<AuthxiOptions, 'clientId' | 'redirectUri' | 'scope' | 'sessionTtlSec'>> & AuthxiOptions;
    private readonly store: KeyValue;
    private readonly txStore: KeyValue;
    private readonly listeners = new Set<(session: AuthxiSession | null) => void>();
    private readonly sessionKey: string;

    constructor(options: AuthxiOptions) {
        this.issuer = normalizeIssuer(options.issuer);
        this.options = { scope: 'openid email profile', sessionTtlSec: 12 * 3600, ...options };
        this.sessionKey = `authxi:session:${options.clientId}`;
        this.store = pickStorage(options.storage ?? 'local');
        // The in-flight sign-in stays with the tab that started it.
        this.txStore = pickStorage(options.storage === 'memory' ? 'memory' : 'session');

        // localStorage changes from other tabs (sign-in, sign-out) arrive as storage events.
        if (typeof window !== 'undefined' && (options.storage ?? 'local') === 'local') {
            window.addEventListener('storage', (event) => {
                if (event.key === this.sessionKey) {
                    this.emit();
                }
            });
        }
    }

    private get fetchFn(): FetchLike {
        return this.options.fetch ?? ((input, init) => fetch(input, init));
    }

    /** Builds the /authorize URL and stores state, nonce, PKCE verifier and returnTo for the callback. */
    async buildLoginUrl(options: LoginOptions = {}): Promise<string> {
        const metadata = await discover(this.issuer, this.fetchFn);
        const fallback = typeof location !== 'undefined' ? location.pathname + location.search + location.hash : '/';
        const requested = options.returnTo ?? fallback;
        const returnTo = safeReturnTo(requested);
        if (options.returnTo !== undefined && returnTo === null) {
            throw new AuthxiError('invalid_return_to', 'returnTo must be a path on this site, like "/billing".');
        }

        const state = randomString(24);
        const nonce = randomString(24);
        const pkce = await createPkce();
        this.cleanTransactions();
        this.txStore.set(
            TX_PREFIX + state,
            JSON.stringify({
                verifier: pkce.verifier,
                nonce,
                returnTo: returnTo ?? '/',
                redirectUri: this.options.redirectUri,
                createdAt: Date.now(),
            } satisfies Transaction),
        );

        const url = new URL(metadata.authorization_endpoint);
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('client_id', this.options.clientId);
        url.searchParams.set('redirect_uri', this.options.redirectUri);
        url.searchParams.set('scope', this.options.scope);
        url.searchParams.set('state', state);
        url.searchParams.set('nonce', nonce);
        url.searchParams.set('code_challenge', pkce.challenge);
        url.searchParams.set('code_challenge_method', pkce.method);
        if (options.prompt) {
            url.searchParams.set('prompt', options.prompt);
        }
        if (options.loginHint) {
            url.searchParams.set('login_hint', options.loginHint);
        }
        applyStepUp(url, options);

        return url.toString();
    }

    /**
     * Sends the user through a fresh two-step verification check, then back to `returnTo`. If they haven't set up a
     * method yet, authxi walks them through it. Check the result with `verifiedWithin()` when they return.
     */
    async stepUp(options: Omit<LoginOptions, 'stepUp' | 'prompt'> = {}): Promise<void> {
        const user = this.getUser();
        await this.login({ ...options, stepUp: true, loginHint: options.loginHint ?? user?.email ?? undefined });
    }

    /** Whether the current session passed a two-step verification check in the last `seconds`. */
    verifiedWithin(seconds: number): boolean {
        return verifiedWithin(this.getSession()?.claims, seconds);
    }

    /** The user's security page on authxi, where they manage their two-step verification methods. */
    async accountUrl(options: { returnTo?: string } = {}): Promise<string> {
        const metadata = await discover(this.issuer, this.fetchFn);
        const url = new URL('account', metadata.issuer.endsWith('/') ? metadata.issuer : `${metadata.issuer}/`);
        url.searchParams.set('client_id', this.options.clientId);
        if (typeof location !== 'undefined') {
            const back = safeReturnTo(options.returnTo ?? location.pathname + location.search) ?? '/';
            url.searchParams.set('return_to', new URL(back, location.origin).toString());
        }

        return url.toString();
    }

    /** Redirects the browser to authxi to sign in. */
    async login(options: LoginOptions = {}): Promise<void> {
        const url = await this.buildLoginUrl(options);
        (this.options.navigate ?? ((u: string) => window.location.assign(u)))(url);
    }

    /** Whether `url` (default: the current page) is an authxi response on the callback page. */
    isCallback(url: string = location.href): boolean {
        const current = new URL(url);
        const callback = new URL(this.options.redirectUri, current.origin);

        return (
            current.origin === callback.origin &&
            current.pathname === callback.pathname &&
            current.searchParams.has('state') &&
            (current.searchParams.has('code') || current.searchParams.has('error'))
        );
    }

    /** Completes sign-in on the callback page and starts the app session. Throws `AuthxiError` (show `description` on `access_denied`). */
    async handleRedirect(url: string = location.href): Promise<RedirectResult> {
        const params = new URL(url).searchParams;
        const state = params.get('state');
        const code = params.get('code');
        const error = params.get('error');
        if (!state || (!code && !error)) {
            throw new AuthxiError('not_a_callback', 'This page was not opened by authxi.');
        }

        // Single use: a replayed callback finds no transaction.
        const raw = this.txStore.get(TX_PREFIX + state);
        this.txStore.remove(TX_PREFIX + state);
        const tx = raw ? (JSON.parse(raw) as Transaction) : null;
        if (!tx || Date.now() - tx.createdAt > TX_TTL_MS) {
            throw new AuthxiError('state_mismatch', 'This sign-in link has expired or was opened in another browser. Sign in again.');
        }
        if (error) {
            // Carries returnTo so a cancelled step-up can go back to the page that asked for it.
            throw Object.assign(new AuthxiError(error, undefined, params.get('error_description')), { returnTo: tx.returnTo });
        }

        const metadata = await discover(this.issuer, this.fetchFn);
        const body = new URLSearchParams({
            grant_type: 'authorization_code',
            code: code!,
            redirect_uri: tx.redirectUri,
            client_id: this.options.clientId,
            code_verifier: tx.verifier,
        });
        let response: Response;
        try {
            response = await this.fetchFn(metadata.token_endpoint, {
                method: 'POST',
                headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
                body: body.toString(),
            });
        } catch (e) {
            throw new AuthxiError('token_exchange_failed', `Couldn't reach authxi: ${(e as Error).message}`);
        }
        const tokens = (await response.json().catch(() => ({}))) as { id_token?: string; error?: string; error_description?: string };
        if (!response.ok || !tokens.id_token) {
            throw new AuthxiError(
                tokens.error ?? 'token_exchange_failed',
                undefined,
                tokens.error_description ?? `authxi answered ${response.status}.`,
            );
        }

        const claims = await verifyIdToken(tokens.id_token, {
            issuer: this.issuer,
            audience: this.options.clientId,
            nonce: tx.nonce,
            fetch: this.fetchFn,
        });
        const session: AuthxiSession = {
            user: userFromClaims(claims),
            claims,
            idToken: tokens.id_token,
            expiresAt: Date.now() + this.options.sessionTtlSec * 1000,
        };
        this.store.set(this.sessionKey, JSON.stringify(session));
        this.emit();

        return { ...session, returnTo: safeReturnTo(tx.returnTo) ?? '/' };
    }

    /** The current app session, or null when signed out or expired. */
    getSession(): AuthxiSession | null {
        const raw = this.store.get(this.sessionKey);
        if (!raw) {
            return null;
        }
        try {
            const session = JSON.parse(raw) as AuthxiSession;
            if (session.expiresAt > Date.now()) {
                return session;
            }
        } catch {
            // Corrupt: treat as signed out.
        }
        this.store.remove(this.sessionKey);

        return null;
    }

    /** The signed-in user, or null. */
    getUser(): AuthxiUser | null {
        return this.getSession()?.user ?? null;
    }

    /** Whether there is a current app session. */
    isAuthenticated(): boolean {
        return this.getSession() !== null;
    }

    /** Ends the app session. Unless `localOnly`, also ends the authxi session and redirects to `postLogoutRedirectUri`. */
    async logout(options: { localOnly?: boolean } = {}): Promise<void> {
        const session = this.getSession();
        this.store.remove(this.sessionKey);
        this.emit();
        if (options.localOnly) {
            return;
        }
        const metadata = await discover(this.issuer, this.fetchFn);
        if (!metadata.end_session_endpoint) {
            return;
        }
        const url = new URL(metadata.end_session_endpoint);
        url.searchParams.set('client_id', this.options.clientId);
        url.searchParams.set('post_logout_redirect_uri', this.options.postLogoutRedirectUri ?? `${location.origin}/`);
        if (session) {
            url.searchParams.set('id_token_hint', session.idToken);
        }
        (this.options.navigate ?? ((u: string) => window.location.assign(u)))(url.toString());
    }

    /** Subscribes to session changes in this tab or another. Returns an unsubscribe function. */
    onChange(listener: (session: AuthxiSession | null) => void): () => void {
        this.listeners.add(listener);

        return () => this.listeners.delete(listener);
    }

    private emit(): void {
        const session = this.getSession();
        this.listeners.forEach((l) => l(session));
    }

    private cleanTransactions(): void {
        for (const key of this.txStore.keys()) {
            if (!key.startsWith(TX_PREFIX)) {
                continue;
            }
            try {
                const tx = JSON.parse(this.txStore.get(key) ?? '') as Transaction;
                if (Date.now() - tx.createdAt > TX_TTL_MS) {
                    this.txStore.remove(key);
                }
            } catch {
                this.txStore.remove(key);
            }
        }
    }
}

/** Creates the browser client for one application. */
export function createAuthxi(options: AuthxiOptions): AuthxiClient {
    return new AuthxiClient(options);
}

interface KeyValue {
    get(key: string): string | null;
    set(key: string, value: string): void;
    remove(key: string): void;
    keys(): string[];
}

function pickStorage(kind: 'local' | 'session' | 'memory'): KeyValue {
    if (kind !== 'memory' && typeof window !== 'undefined') {
        try {
            const s = kind === 'local' ? window.localStorage : window.sessionStorage;
            const probe = '__authxi_probe__';
            s.setItem(probe, '1');
            s.removeItem(probe);

            return {
                get: (k) => s.getItem(k),
                set: (k, v) => s.setItem(k, v),
                remove: (k) => s.removeItem(k),
                keys: () => Array.from({ length: s.length }, (_, i) => s.key(i)!).filter(Boolean),
            };
        } catch {
            // Storage blocked (private mode, sandboxed iframe): fall through to memory.
        }
    }
    const map = new Map<string, string>();

    return {
        get: (k) => map.get(k) ?? null,
        set: (k, v) => void map.set(k, v),
        remove: (k) => void map.delete(k),
        keys: () => [...map.keys()],
    };
}
