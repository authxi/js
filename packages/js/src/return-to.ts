/**
 * Returns `value` if it is a path on the app's own origin, else null. Rejecting absolute URLs, `//host`,
 * `/\host` and control characters keeps the callback from being used as an open redirect.
 */
export function safeReturnTo(value: unknown): string | null {
    if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
        return null;
    }
    if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) {
        return null;
    }
    // Browsers may strip control characters or read a backslash as a slash, turning "/\t/evil" into "//evil".
    if (/[\u0000-\u001f\u007f\\]/.test(value)) {
        return null;
    }
    try {
        // Resolve against a dummy origin: if the origin changes, it wasn't a relative path.
        const url = new URL(value, 'https://app.invalid');
        if (url.origin !== 'https://app.invalid') {
            return null;
        }

        return url.pathname + url.search + url.hash;
    } catch {
        return null;
    }
}
