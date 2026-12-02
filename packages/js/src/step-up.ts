import type { IdTokenClaims } from './jwt.js';

export interface StepUpOptions {
    /** Ask for a two-step verification check even when the user is already signed in. */
    stepUp?: boolean;
    /** Shown on the check, e.g. "Pay invoice INV-1042". Keep it short; it is cut at 120 characters. */
    reason?: string;
    /** Accept a check passed within this many seconds instead of asking again. Default 0: always ask. */
    maxAge?: number;
}

/** Adds the step-up parameters to an /authorize URL. */
export function applyStepUp(url: URL, options: StepUpOptions): void {
    if (!options.stepUp) {
        return;
    }
    url.searchParams.set('acr_values', 'mfa');
    if (options.reason) {
        url.searchParams.set('reason', options.reason.slice(0, 120));
    }
    if (options.maxAge && options.maxAge > 0) {
        url.searchParams.set('max_age', String(Math.floor(options.maxAge)));
    }
}

/** Whether the token shows a two-step verification check in the last `seconds`. Use it before a sensitive action. */
export function verifiedWithin(claims: IdTokenClaims | null | undefined, seconds: number, now = Date.now()): boolean {
    const at = claims?.mfa_time;

    return typeof at === 'number' && now - at * 1000 <= seconds * 1000 && now >= at * 1000 - 60_000;
}
