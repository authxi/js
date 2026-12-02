/**
 * Error thrown by the SDKs. `code` is an OAuth error from authxi (`access_denied`, `login_required`, ...)
 * or an SDK check: `state_mismatch`, `invalid_token`, `discovery_failed`, `token_exchange_failed`, `invalid_return_to`, `not_a_callback`.
 */
export class AuthxiError extends Error {
    readonly code: string;
    /** authxi's `error_description`, when sent. */
    readonly description: string | null;
    /** Where the failed sign-in or step-up was meant to return to, when known. */
    readonly returnTo: string | null = null;

    constructor(code: string, message?: string, description: string | null = null) {
        super(message ?? description ?? code);
        this.name = 'AuthxiError';
        this.code = code;
        this.description = description;
    }
}
