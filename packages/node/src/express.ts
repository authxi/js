import { AuthxiError, safeReturnTo } from '@authxi/js';
import type { CallbackError, CallbackResult, AuthxiServer } from './server.js';

/** The parts of an Express, Connect or `node:http` request the middleware reads. */
export interface RequestLike {
    method?: string;
    url?: string;
    /** Full path when mounted under a prefix (Express). */
    originalUrl?: string;
    headers: Record<string, string | string[] | undefined>;
}

/** The parts of an Express or `node:http` response the middleware uses. */
export interface ResponseLike {
    statusCode: number;
    setHeader(name: string, value: string | number | readonly string[]): unknown;
    getHeader(name: string): string | number | string[] | undefined;
    end(body?: string): unknown;
    /** Express's `res.append` and `res.redirect`, used when present. */
    append?(name: string, value: string | string[]): unknown;
    redirect?(url: string): unknown;
    headersSent?: boolean;
}

export type NextLike = (error?: unknown) => void;

export interface ExpressAuthxiOptions<Req extends RequestLike = RequestLike, Res extends ResponseLike = ResponseLike> {
    /** Path that starts sign-in, e.g. `GET /login?returnTo=/billing`. Default "/login". */
    loginPath?: string;
    /** Callback path. Default: the path of the server's redirectUri. */
    callbackPath?: string;
    /** Path that signs out of authxi and returns to postLogoutRedirectUri. Default "/logout". */
    logoutPath?: string;
    /** Used when `?returnTo=` is missing or not a same-origin path. Default "/". */
    defaultReturnTo?: string;
    /** Called with the verified user: create your session, then `res.redirect(result.returnTo)`. */
    onSignIn: (req: Req, res: Res, result: CallbackResult) => void | Promise<void>;
    /** Called when sign-in fails (`access_denied`, `state_mismatch`, ...). Default: a plain-text 400 or 403. */
    onError?: (req: Req, res: Res, error: AuthxiError) => void | Promise<void>;
    /** Called before redirecting to authxi's logout: end your session here. */
    onSignOut?: (req: Req, res: Res) => void | Promise<void>;
    /** Returns the user's stored ID token, sent as `id_token_hint` on logout. */
    getIdToken?: (req: Req) => string | null | undefined;
}

/** Middleware that serves the login, callback and logout routes. Mount it at the root with `app.use()`. */
export function expressAuthxi<Req extends RequestLike = RequestLike, Res extends ResponseLike = ResponseLike>(
    server: AuthxiServer,
    options: ExpressAuthxiOptions<Req, Res>,
): (req: Req, res: Res, next?: NextLike) => Promise<void> {
    const loginPath = options.loginPath ?? '/login';
    const logoutPath = options.logoutPath ?? '/logout';
    const callbackPath = options.callbackPath ?? new URL(server.options.redirectUri).pathname;
    const defaultReturnTo = options.defaultReturnTo ?? '/';

    return async (req, res, next) => {
        const target = req.originalUrl ?? req.url ?? '/';
        const url = new URL(target, 'http://request.invalid');
        const method = (req.method ?? 'GET').toUpperCase();
        if (method !== 'GET' || ![loginPath, callbackPath, logoutPath].includes(url.pathname)) {
            next?.();

            return;
        }

        try {
            if (url.pathname === loginPath) {
                const requested = url.searchParams.get('returnTo');
                const returnTo = (requested !== null && safeReturnTo(requested)) || defaultReturnTo;
                const login = await server.createLoginRedirect({ returnTo });
                appendSetCookie(res, login.cookie.header);
                redirect(res, login.url);
            } else if (url.pathname === callbackPath) {
                let result: CallbackResult;
                try {
                    result = await server.handleCallback({ url: target, cookieHeader: headerValue(req.headers.cookie) });
                } catch (e) {
                    const error: CallbackError = e instanceof AuthxiError ? e : new AuthxiError('unknown_error', (e as Error).message);
                    if (error.clearCookie) {
                        appendSetCookie(res, error.clearCookie.header);
                    }
                    await (options.onError ?? defaultOnError)(req, res, error);

                    return;
                }
                appendSetCookie(res, result.clearCookie.header);
                await options.onSignIn(req, res, result);
            } else {
                const idToken = options.getIdToken?.(req) ?? undefined;
                await options.onSignOut?.(req, res);
                redirect(res, await server.logoutUrl({ idToken }));
            }
        } catch (e) {
            if (next) {
                next(e);
            } else {
                res.statusCode = 500;
                res.end('Internal Server Error');
            }
        }
    };
}

function defaultOnError(_req: RequestLike, res: ResponseLike, error: AuthxiError): void {
    res.statusCode = error.code === 'access_denied' ? 403 : 400;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end(`Sign-in failed: ${error.description ?? error.message}`);
}

function headerValue(value: string | string[] | undefined): string | undefined {
    return Array.isArray(value) ? value.join('; ') : value;
}

/** Appends a Set-Cookie header without dropping ones already set. */
export function appendSetCookie(res: ResponseLike, header: string): void {
    if (typeof res.append === 'function') {
        res.append('Set-Cookie', header);

        return;
    }
    const existing = res.getHeader('Set-Cookie');
    const list = existing === undefined ? [] : Array.isArray(existing) ? existing : [String(existing)];
    res.setHeader('Set-Cookie', [...list, header]);
}

function redirect(res: ResponseLike, url: string): void {
    if (typeof res.redirect === 'function') {
        res.redirect(url);

        return;
    }
    res.statusCode = 302;
    res.setHeader('Location', url);
    res.end();
}
