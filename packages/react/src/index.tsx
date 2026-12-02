import { AuthxiError, createAuthxi } from '@authxi/js';
import type { AuthxiClient, AuthxiOptions, AuthxiSession, AuthxiUser, LoginOptions } from '@authxi/js';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import type { ButtonHTMLAttributes, CSSProperties, ReactNode } from 'react';

export { AuthxiError } from '@authxi/js';
export type { AuthxiUser, AuthxiSession, LoginOptions } from '@authxi/js';

export interface AuthState {
    isLoading: boolean;
    isAuthenticated: boolean;
    user: AuthxiUser | null;
    session: AuthxiSession | null;
    /** The last sign-in failure, e.g. `access_denied` with authxi's reason in `description`. */
    error: AuthxiError | null;
    login: (options?: LoginOptions) => Promise<void>;
    logout: (options?: { localOnly?: boolean }) => Promise<void>;
    /** Sends the user through a fresh two-step verification check and back to `returnTo` (default: this page). */
    stepUp: (options?: Omit<LoginOptions, 'stepUp' | 'prompt'>) => Promise<void>;
    /** Whether the session passed a two-step verification check in the last `seconds`. */
    verifiedWithin: (seconds: number) => boolean;
    clearError: () => void;
    client: AuthxiClient;
}

const AuthContext = createContext<AuthState | null>(null);

interface ProviderBase {
    children: ReactNode;
    /** Navigates to `returnTo` after a successful callback. Default: `history.replaceState`, no reload. */
    onRedirect?: (returnTo: string) => void;
}

/** Either the client options (issuer, clientId, redirectUri, ...) or a `client` from `createAuthxi()`. */
export type AuthxiProviderProps = ProviderBase & ((AuthxiOptions & { client?: undefined }) | { client: AuthxiClient });

/** Provides auth state to `useAuth()` and completes sign-in when the page is the callback. */
export function AuthxiProvider(props: AuthxiProviderProps) {
    const { children, onRedirect } = props;
    // Options are read once; the client lives as long as the provider.
    const clientRef = useRef<AuthxiClient | null>(props.client ?? null);
    clientRef.current ??= createAuthxi(props as AuthxiOptions);
    const client = clientRef.current;

    const session = useSyncExternalStore(
        useCallback((onStoreChange) => client.onChange(onStoreChange), [client]),
        () => sessionKey(client),
        () => null,
    );
    const current = useMemo(() => client.getSession(), [session, client]); // eslint-disable-line react-hooks/exhaustive-deps

    const isCallback = typeof window !== 'undefined' && client.isCallback(window.location.href);
    const [handling, setHandling] = useState(isCallback);
    const [error, setError] = useState<AuthxiError | null>(null);
    const handledRef = useRef(false);
    const redirectRef = useRef(onRedirect);
    redirectRef.current = onRedirect;

    useEffect(() => {
        if (!isCallback || handledRef.current) {
            return;
        }
        // StrictMode runs effects twice; a code can only be exchanged once.
        handledRef.current = true;
        client
            .handleRedirect(window.location.href)
            .then(({ returnTo }) => {
                setHandling(false);
                (redirectRef.current ?? defaultRedirect)(returnTo);
            })
            .catch((e: unknown) => {
                const failure = e instanceof AuthxiError ? e : new AuthxiError('unknown_error', (e as Error).message);
                setError(failure);
                setHandling(false);
                // A refused step-up leaves the user signed in: go back to the page that asked, with `error` set.
                if (client.isAuthenticated() && failure.returnTo) {
                    (redirectRef.current ?? defaultRedirect)(failure.returnTo);
                }
            });
    }, [client, isCallback]);

    const value = useMemo<AuthState>(
        () => ({
            isLoading: handling,
            isAuthenticated: current !== null,
            user: current?.user ?? null,
            session: current,
            error,
            login: (opts) => client.login(opts),
            logout: (opts) => client.logout(opts),
            stepUp: (opts) => client.stepUp(opts),
            verifiedWithin: (seconds) => client.verifiedWithin(seconds),
            clearError: () => setError(null),
            client,
        }),
        [handling, current, error, client],
    );

    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function sessionKey(client: AuthxiClient): string | null {
    const s = client.getSession();

    return s ? `${s.user.id}:${s.expiresAt}` : null;
}

function defaultRedirect(returnTo: string): void {
    window.history.replaceState(null, '', returnTo);
    window.dispatchEvent(new PopStateEvent('popstate'));
}

/** Auth state and actions from the nearest `<AuthxiProvider>`. */
export function useAuth(): AuthState {
    const value = useContext(AuthContext);
    if (!value) {
        throw new Error('useAuth() must be used inside <AuthxiProvider>.');
    }

    return value;
}

/** The signed-in user, or null. */
export function useUser(): AuthxiUser | null {
    return useAuth().user;
}

/** Renders children when signed in; otherwise starts sign-in, returns to this page, and renders `fallback` meanwhile. */
export function RequireAuth({
    children,
    fallback = null,
    loginOptions,
}: {
    children: ReactNode;
    fallback?: ReactNode;
    loginOptions?: Omit<LoginOptions, 'returnTo'>;
}) {
    const { isLoading, isAuthenticated, error, login } = useAuth();
    const started = useRef(false);
    // After a sign-out on this page, a new sign-in would race the /logout redirect and sign the user back in.
    const wasAuthenticated = useRef(false);
    wasAuthenticated.current ||= isAuthenticated;
    useEffect(() => {
        if (!isLoading && !isAuthenticated && !error && !started.current && !wasAuthenticated.current) {
            started.current = true;
            void login({ ...loginOptions, returnTo: window.location.pathname + window.location.search + window.location.hash });
        }
    }, [isLoading, isAuthenticated, error, login, loginOptions]);

    if (isAuthenticated) {
        return <>{children}</>;
    }

    return <>{fallback}</>;
}

/** Renders children only when signed in. */
export function SignedIn({ children }: { children: ReactNode }) {
    return useAuth().isAuthenticated ? <>{children}</> : null;
}

/** Renders children only when signed out. */
export function SignedOut({ children }: { children: ReactNode }) {
    const { isAuthenticated, isLoading } = useAuth();

    return !isAuthenticated && !isLoading ? <>{children}</> : null;
}

const GOOGLE_G = (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
        <path
            fill="#EA4335"
            d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
        />
        <path
            fill="#4285F4"
            d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
        />
        <path
            fill="#FBBC05"
            d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
        />
        <path
            fill="#34A853"
            d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
        />
    </svg>
);

/** "Sign in with Google" button. Default styles apply unless `className` is set; `returnTo` defaults to this page. */
export function SignInButton({
    children,
    returnTo,
    prompt,
    style,
    ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { returnTo?: string; prompt?: LoginOptions['prompt'] }) {
    const { login } = useAuth();
    const [busy, setBusy] = useState(false);
    const base: CSSProperties = rest.className
        ? {}
        : {
              display: 'inline-flex',
              alignItems: 'center',
              gap: 10,
              height: 40,
              padding: '0 16px',
              borderRadius: 8,
              border: '1px solid #dadce0',
              background: '#fff',
              color: '#1f1f1f',
              font: '500 14px/1 system-ui, sans-serif',
              cursor: 'pointer',
          };

    return (
        <button
            type="button"
            disabled={busy || rest.disabled}
            {...rest}
            style={{ ...base, ...style }}
            onClick={(e) => {
                rest.onClick?.(e);
                if (!e.defaultPrevented) {
                    setBusy(true);
                    void login({ returnTo, prompt }).catch(() => setBusy(false));
                }
            }}
        >
            {GOOGLE_G}
            {children ?? 'Sign in with Google'}
        </button>
    );
}

/** Avatar and name with a sign-out menu. */
export function UserButton({ showName = true, afterSignOut = 'authxi' }: { showName?: boolean; afterSignOut?: 'authxi' | 'local' }) {
    const { user, logout } = useAuth();
    const [open, setOpen] = useState(false);
    const ref = useRef<HTMLDivElement>(null);
    useEffect(() => {
        const close = (e: MouseEvent) => {
            if (ref.current && !ref.current.contains(e.target as Node)) {
                setOpen(false);
            }
        };
        document.addEventListener('mousedown', close);

        return () => document.removeEventListener('mousedown', close);
    }, []);
    if (!user) {
        return null;
    }
    const label = user.name ?? user.email ?? 'Account';
    const initials = label
        .split(/\s+/)
        .map((p) => p[0])
        .slice(0, 2)
        .join('')
        .toUpperCase();

    return (
        <div ref={ref} style={{ position: 'relative', display: 'inline-block', font: '14px system-ui, sans-serif' }}>
            <button
                type="button"
                onClick={() => setOpen((o) => !o)}
                aria-haspopup="menu"
                aria-expanded={open}
                style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    border: 0,
                    background: 'transparent',
                    cursor: 'pointer',
                    color: 'inherit',
                    font: 'inherit',
                    padding: 4,
                }}
            >
                {user.picture ? (
                    <img src={user.picture} alt="" width={28} height={28} style={{ borderRadius: '50%' }} />
                ) : (
                    <span
                        style={{
                            width: 28,
                            height: 28,
                            borderRadius: '50%',
                            display: 'grid',
                            placeItems: 'center',
                            background: '#e0e7ff',
                            color: '#3730a3',
                            fontSize: 12,
                            fontWeight: 600,
                        }}
                    >
                        {initials}
                    </span>
                )}
                {showName && <span>{label}</span>}
            </button>
            {open && (
                <div
                    role="menu"
                    style={{
                        position: 'absolute',
                        right: 0,
                        top: '100%',
                        marginTop: 4,
                        minWidth: 220,
                        padding: 8,
                        borderRadius: 10,
                        border: '1px solid #e5e7eb',
                        background: '#fff',
                        color: '#111827',
                        boxShadow: '0 8px 24px rgb(0 0 0 / 0.12)',
                        zIndex: 50,
                    }}
                >
                    <div style={{ padding: '6px 8px 10px', borderBottom: '1px solid #f3f4f6', marginBottom: 6 }}>
                        <div style={{ fontWeight: 600 }}>{user.name}</div>
                        <div style={{ color: '#6b7280', fontSize: 12 }}>{user.email}</div>
                    </div>
                    <button
                        type="button"
                        role="menuitem"
                        onClick={() => void logout({ localOnly: afterSignOut === 'local' })}
                        style={{
                            width: '100%',
                            textAlign: 'left',
                            border: 0,
                            background: 'transparent',
                            padding: '6px 8px',
                            borderRadius: 6,
                            cursor: 'pointer',
                            font: 'inherit',
                            color: 'inherit',
                        }}
                    >
                        Sign out
                    </button>
                </div>
            )}
        </div>
    );
}
