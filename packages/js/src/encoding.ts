// base64url without padding (RFC 4648 section 5).

export function bytesToBase64url(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }

    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64urlToBytes(value: string): Uint8Array<ArrayBuffer> {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

export function stringToBase64url(value: string): string {
    return bytesToBase64url(new TextEncoder().encode(value));
}

export function base64urlToString(value: string): string {
    return new TextDecoder().decode(base64urlToBytes(value));
}

/** Random base64url string from `bytes` random bytes (32 bytes give 43 characters). */
export function randomString(bytes = 32): string {
    return bytesToBase64url(crypto.getRandomValues(new Uint8Array(bytes)));
}
