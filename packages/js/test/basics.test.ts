import { describe, expect, it } from 'vitest';
import {
    base64urlToString,
    bytesToBase64url,
    base64urlToBytes,
    createPkce,
    pkceChallenge,
    safeReturnTo,
    stringToBase64url,
} from '../src/index.js';

describe('PKCE', () => {
    it('matches the RFC 7636 appendix B vector', async () => {
        expect(await pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    });

    it('creates a 43-character verifier with its S256 challenge', async () => {
        const pkce = await createPkce();
        expect(pkce.verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(pkce.method).toBe('S256');
        expect(pkce.challenge).toBe(await pkceChallenge(pkce.verifier));
    });
});

describe('base64url', () => {
    it('round-trips bytes and UTF-8 without padding', () => {
        const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0x00, 0x01]);
        const encoded = bytesToBase64url(bytes);
        expect(encoded).not.toMatch(/[+/=]/);
        expect([...base64urlToBytes(encoded)]).toEqual([...bytes]);
        expect(base64urlToString(stringToBase64url('héllo ✓'))).toBe('héllo ✓');
    });
});

describe('safeReturnTo', () => {
    it('accepts same-origin paths with query and hash', () => {
        expect(safeReturnTo('/a?b#c')).toBe('/a?b#c');
        expect(safeReturnTo('/billing/invoices?tab=due')).toBe('/billing/invoices?tab=due');
        expect(safeReturnTo('/')).toBe('/');
    });

    it.each([
        ['protocol-relative', '//x'],
        ['backslash host', '/\\x'],
        ['absolute URL', 'https://x'],
        ['javascript: URL', 'javascript:alert(1)'],
        ['relative without slash', 'billing'],
        ['newline', '/a\nb'],
        ['tab', '/\t/evil.example'],
        ['NUL', '/a\u0000'],
        ['DEL', '/a\u007f'],
        ['backslash later', '/a\\b'],
        ['empty', ''],
        ['too long', '/' + 'a'.repeat(2048)],
    ])('rejects %s', (_label, value) => {
        expect(safeReturnTo(value)).toBeNull();
    });

    it('rejects non-strings', () => {
        expect(safeReturnTo(undefined)).toBeNull();
        expect(safeReturnTo(null)).toBeNull();
        expect(safeReturnTo(42)).toBeNull();
    });
});
