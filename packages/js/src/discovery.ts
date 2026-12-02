import { AuthxiError } from './errors.js';

/** The fields of `{issuer}/.well-known/openid-configuration` the SDKs use. */
export interface ProviderMetadata {
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    userinfo_endpoint?: string;
    jwks_uri: string;
    end_session_endpoint?: string;
    id_token_signing_alg_values_supported?: string[];
    code_challenge_methods_supported?: string[];
}

export interface Jwk {
    kty: string;
    kid?: string;
    alg?: string;
    use?: string;
    n?: string;
    e?: string;
    crv?: string;
    x?: string;
    y?: string;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export function normalizeIssuer(issuer: string): string {
    return issuer.replace(/\/+$/, '');
}

const metadataCache = new Map<string, Promise<ProviderMetadata>>();
const jwksCache = new Map<string, { keys: Jwk[]; fetchedAt: number }>();
const JWKS_TTL_MS = 10 * 60_000;

/** Fetches the issuer's discovery document. Cached per issuer; failures are not cached. */
export function discover(issuer: string, fetchFn: FetchLike = fetch): Promise<ProviderMetadata> {
    const iss = normalizeIssuer(issuer);
    let pending = metadataCache.get(iss);
    if (!pending) {
        pending = (async () => {
            let response: Response;
            try {
                response = await fetchFn(`${iss}/.well-known/openid-configuration`, { headers: { accept: 'application/json' } });
            } catch (error) {
                throw new AuthxiError('discovery_failed', `Couldn't reach ${iss}: ${(error as Error).message}`);
            }
            if (!response.ok) {
                throw new AuthxiError('discovery_failed', `${iss} answered ${response.status} to discovery.`);
            }
            const metadata = (await response.json()) as ProviderMetadata;
            if (normalizeIssuer(metadata.issuer) !== iss) {
                throw new AuthxiError('discovery_failed', `Discovery says the issuer is ${metadata.issuer}, expected ${iss}.`);
            }

            return metadata;
        })();
        metadataCache.set(iss, pending);
        pending.catch(() => metadataCache.delete(iss));
    }

    return pending;
}

/** Fetches the issuer's signing keys, cached for 10 minutes. `forceRefresh` bypasses the cache after a key rotation. */
export async function getJwks(jwksUri: string, fetchFn: FetchLike = fetch, forceRefresh = false): Promise<Jwk[]> {
    const cached = jwksCache.get(jwksUri);
    if (cached && !forceRefresh && Date.now() - cached.fetchedAt < JWKS_TTL_MS) {
        return cached.keys;
    }
    const response = await fetchFn(jwksUri, { headers: { accept: 'application/json' } });
    if (!response.ok) {
        throw new AuthxiError('invalid_token', `Couldn't read the signing keys (${response.status}).`);
    }
    const { keys } = (await response.json()) as { keys: Jwk[] };
    jwksCache.set(jwksUri, { keys, fetchedAt: Date.now() });

    return keys;
}

/** Clears cached discovery documents and keys (for tests). */
export function clearCaches(): void {
    metadataCache.clear();
    jwksCache.clear();
}
