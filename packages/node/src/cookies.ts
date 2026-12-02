import { createHmac, timingSafeEqual } from 'node:crypto';
import { base64urlToString, stringToBase64url } from '@authxi/js';

/** A cookie to set or clear on the response. `header` is the full `Set-Cookie` value. */
export interface SetCookie {
    name: string;
    value: string;
    options: {
        httpOnly: boolean;
        secure: boolean;
        sameSite: 'lax';
        path: string;
        /** In seconds, like `Max-Age`. Express's `res.cookie()` takes milliseconds, so prefer `header`. */
        maxAge: number;
    };
    header: string;
}

/** Parses a `Cookie` request header into `{ name: value }`. The first occurrence of a name wins. */
export function parseCookies(header: string | null | undefined): Record<string, string> {
    const cookies: Record<string, string> = {};
    if (!header) {
        return cookies;
    }
    for (const part of header.split(';')) {
        const eq = part.indexOf('=');
        if (eq < 0) {
            continue;
        }
        const name = part.slice(0, eq).trim();
        let value = part.slice(eq + 1).trim();
        if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
            value = value.slice(1, -1);
        }
        if (!name || name in cookies) {
            continue;
        }
        try {
            cookies[name] = decodeURIComponent(value);
        } catch {
            cookies[name] = value;
        }
    }

    return cookies;
}

export function buildSetCookie(name: string, value: string, maxAge: number, secure: boolean): SetCookie {
    const options = { httpOnly: true, secure, sameSite: 'lax' as const, path: '/', maxAge };
    const parts = [`${name}=${encodeURIComponent(value)}`, `Path=/`, `Max-Age=${maxAge}`];
    if (maxAge <= 0) {
        parts.push('Expires=Thu, 01 Jan 1970 00:00:00 GMT');
    }
    parts.push('HttpOnly', 'SameSite=Lax');
    if (secure) {
        parts.push('Secure');
    }

    return { name, value, options, header: parts.join('; ') };
}

// `<base64url JSON>.<HMAC-SHA256>`: signed, not encrypted, so the contents are readable but tamper-proof.
export function signValue(payload: unknown, secret: string): string {
    const data = stringToBase64url(JSON.stringify(payload));

    return `${data}.${mac(data, secret)}`;
}

// Null when the value is malformed or the MAC doesn't match.
export function unsignValue<T>(value: string, secret: string): T | null {
    const dot = value.lastIndexOf('.');
    if (dot <= 0) {
        return null;
    }
    const data = value.slice(0, dot);
    const given = Buffer.from(value.slice(dot + 1));
    const expected = Buffer.from(mac(data, secret));
    // Constant-time compare so the MAC can't be guessed byte by byte from response timing.
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
        return null;
    }
    try {
        return JSON.parse(base64urlToString(data)) as T;
    } catch {
        return null;
    }
}

function mac(data: string, secret: string): string {
    return createHmac('sha256', secret).update(data).digest('base64url');
}
