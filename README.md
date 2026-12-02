<p>
  <a href="https://authxi.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-dark.svg" />
      <img src="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-light.svg" alt="authxi" width="160" />
    </picture>
  </a>
</p>

# authxi JavaScript SDKs

[authxi](https://authxi.com) is an OpenID Connect provider that signs users in with Google, with optional two-step
verification. Your app redirects to `https://{workspace}.authxi.com/authorize`, and authxi returns to your registered
callback with a code. The SDK exchanges the code at `/token`, verifies the RS256 ID token against the issuer's JWKS and
gives you the user. Your app keeps its own session from there.

| Package                              | What it is                                                                                                                                                                       |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`@authxi/js`](packages/js)          | Browser client (`createAuthxi`) and helpers that also run in Node 20+: `verifyIdToken`, `discover`, `safeReturnTo`, PKCE, base64url. A `<script>` build exposes `window.Authxi`. |
| [`@authxi/react`](packages/react)    | `<AuthxiProvider>`, `useAuth()`, `<RequireAuth>`, `<SignInButton>`, `<UserButton>`, `<SignedIn>`, `<SignedOut>`.                                                                 |
| [`@authxi/node`](packages/node)      | Server-side flow: login redirect with a signed transaction cookie, callback, logout URL, Express middleware.                                                                     |
| [`authxi/laravel`](https://github.com/authxi/laravel) | Laravel package (Composer): login and callback routes, `Authxi::provider()` for your own controllers, step-up and the `authxi.verified` middleware. Lives in [github.com/authxi/laravel](https://github.com/authxi/laravel). |

The SDKs use standard OIDC (authorization code with PKCE S256, `state`, `nonce`), so any OIDC library works too. You need
the issuer URL, a client id and, for server apps, a client secret: create an application in the authxi dashboard. The
[quickstart](https://authxi.com/docs/quickstart) walks through it, and [authxi.com/docs](https://authxi.com/docs) has the
rest.

```sh
npm install @authxi/js       # browser apps
npm install @authxi/react    # React apps (includes @authxi/js)
npm install @authxi/node     # Node servers (includes @authxi/js)
```

## `@authxi/js` (browser)

```ts
import { createAuthxi } from '@authxi/js';

const authxi = createAuthxi({
  issuer: 'https://acme.authxi.com',
  clientId: 'app_...',
  redirectUri: `${location.origin}/auth/callback`,
});

// returnTo defaults to the current page
await authxi.login({ returnTo: '/billing/invoices?tab=due' });

// On /auth/callback
const { user, returnTo } = await authxi.handleRedirect();
location.replace(returnTo);

authxi.getUser(); // { id, email, name, picture, ... } or null
await authxi.logout(); // ends the app session and the authxi session
```

Without a bundler, load the script build and call `Authxi.createAuthxi({ ... })`. Pin a version with its integrity
hash, so the browser refuses a file that changed:

```html
<script
  src="https://cdn.authxi.com/authxi@0.1.0.js"
  integrity="sha384-W+Ip9LwhoN9oHbuLrwBDEIFK2ei0+nQd7ByAzh4NCSAtX1VUNJtPJD2sOf23NUoU"
  crossorigin="anonymous"
></script>
<script>
  const authxi = Authxi.createAuthxi({
    issuer: 'https://acme.authxi.com',
    clientId: 'app_...',
    redirectUri: location.origin + '/auth/callback',
  });
</script>
```

`https://cdn.authxi.com/authxi.js` is always the latest release (cached for 5 minutes, so no integrity hash). Versioned
files never change. To get the hash of another version:
`curl -s https://cdn.authxi.com/authxi@0.1.0.js | openssl dgst -sha384 -binary | openssl base64 -A`.
To check an ID token on your API, use `verifyIdToken(token, { issuer, audience: clientId })`.

## `@authxi/react`

```tsx
import { AuthxiProvider, RequireAuth, SignInButton, UserButton, useAuth } from '@authxi/react';

<AuthxiProvider
  issuer="https://acme.authxi.com"
  clientId="app_..."
  redirectUri={`${location.origin}/auth/callback`}
  onRedirect={(returnTo) => router.navigate(returnTo, { replace: true })}
>
  <App />
</AuthxiProvider>;

<RequireAuth fallback={<Spinner />}>
  <Billing />
</RequireAuth>; // signs in first, then returns to this URL
<SignInButton returnTo="/dashboard" />;
<UserButton />;

const { user, isAuthenticated, error, login, logout } = useAuth();
```

On the callback URL the provider completes sign-in and calls `onRedirect(returnTo)`. `useAuth().error` holds a failure
such as `access_denied`, with authxi's reason in `description`. If your router has a `basename`, strip it from
`returnTo` before navigating. Works with React 18 and 19.

## `@authxi/node` (server)

Node 20+, no dependencies besides `@authxi/js`. Works for web apps with a client secret and for public clients using
PKCE only.

```ts
import express from 'express';
import { createAuthxiServer, expressAuthxi } from '@authxi/node';

const authxi = createAuthxiServer({
  issuer: 'https://acme.authxi.com',
  clientId: process.env.AUTHXI_CLIENT_ID!,
  clientSecret: process.env.AUTHXI_CLIENT_SECRET, // sent as client_secret_basic
  redirectUri: 'https://app.acme.com/auth/callback',
  postLogoutRedirectUri: 'https://app.acme.com/',
  cookieSecret: process.env.AUTHXI_COOKIE_SECRET!, // at least 32 characters
});

const app = express();
app.use(
  expressAuthxi(authxi, {
    // Serves GET /login?returnTo=/billing, GET /auth/callback and GET /logout
    onSignIn(req, res, { user, idToken, returnTo }) {
      req.session.user = { id: user.id, email: user.email, idToken };
      res.redirect(returnTo);
    },
    onSignOut: (req) => req.session.destroy(),
    getIdToken: (req) => req.session.user?.idToken,
  }),
);

// Protect a page: send the user through /login and back to this URL
app.get('/billing', (req, res) => {
  if (!req.session.user) return res.redirect(`/login?returnTo=${encodeURIComponent(req.originalUrl)}`);
  // ...
});
```

Without Express, use the client directly:

```ts
const { url, cookie } = await authxi.createLoginRedirect({ returnTo: '/billing' }); // set cookie.header, then 302 to url
const { user, returnTo, clearCookie } = await authxi.handleCallback({ url: req.url, cookieHeader: req.headers.cookie });
const logoutUrl = await authxi.logoutUrl({ idToken });
const claims = await authxi.verifyIdToken(idTokenFromSpa); // checks this issuer and client_id
```

- The transaction cookie (`authxi_tx` by default) holds `{ state, nonce, verifier, returnTo, exp }`, signed with
  HMAC-SHA256. It is HttpOnly, SameSite=Lax, `Path=/`, lasts 10 minutes, and is `Secure` when `redirectUri` is https
  (or with `secureCookies: true`).
- `handleCallback` throws an `AuthxiError` that carries `clearCookie`, so clear the cookie on failure too.
  `state_mismatch` means the cookie is missing, tampered with, expired or for a different `state`.
- `SetCookie.options.maxAge` is in seconds. Express's `res.cookie()` expects milliseconds, so use `cookie.header`.
- Also exported: `parseCookies(header)`, `verifyIdToken`, `safeReturnTo`, `AuthxiError`.

## Laravel

`authxi/laravel` is a Composer package for Laravel 11 to 13 on PHP 8.2+: optional routes that sign the user in to your
guard, and `Authxi::provider()` for your own controllers. Install it with `composer require authxi/laravel`. Docs and source are in
[github.com/authxi/laravel](https://github.com/authxi/laravel).

## returnTo

The callback URL is fixed: authxi only redirects to registered URLs, matched exactly. The page the user started from
travels separately as `returnTo`, stored with the sign-in transaction (in `sessionStorage` for the browser SDK, in a
signed HttpOnly cookie for `@authxi/node`) and never sent to authxi. It must be a path on your own origin:
`safeReturnTo()` rejects `//host`, `/\host`, absolute URLs and control characters, and `login({ returnTo })` throws
`invalid_return_to` for them.

## Errors

Failures come back to the callback as `?error=...&error_description=...&state=...`. The SDKs throw them as `AuthxiError`
with `code` and `description`:

- From authxi: `access_denied`, `login_required` and other OAuth error codes.
- From the SDK: `state_mismatch`, `invalid_token`, `discovery_failed`, `token_exchange_failed`, `invalid_return_to`,
  `not_a_callback`.

## Two-step verification

With Verify on, authxi asks for a second step after Google, depending on the workspace's 2FA mode. Before a sensitive
action, ask for a fresh check (a step-up) and confirm it on return:

```ts
if (!authxi.verifiedWithin(300)) {
  // The user sees "To continue: Pay invoice INV-1042" on authxi, then comes back to returnTo.
  await authxi.stepUp({ reason: 'Pay invoice INV-1042', returnTo: '/billing?pay=INV-1042', maxAge: 300 });
}

const url = await authxi.accountUrl(); // the user's page for managing their methods, with a link back here
```

- `stepUp({ reason, returnTo, maxAge })` sends `acr_values=mfa`. `reason` is shown on the check (up to 120
  characters). With `maxAge`, a check passed within that many seconds is accepted without asking again. A user with no
  method sets one up first.
- `verifiedWithin(seconds)` reads `mfa_time` from the ID token. In React, `useAuth()` has `stepUp` and `verifiedWithin`.
- If the user cancels or fails the check, the callback throws `AuthxiError` with `returnTo` set. They stay signed in, and
  the React provider navigates back to `returnTo` with `error` set.
- ID tokens carry `amr` (`['google', 'mfa', 'otp']`; the last value is `otp`, `hwk` for a passkey, `email` or
  `backup`), `acr: 'mfa'` and `mfa_time` (seconds since epoch) once a check passed in the authxi session.

On a server, pass the same options to `createLoginRedirect` and check the claims after the callback:

```ts
import { verifiedWithin } from '@authxi/node';

const { url, cookie } = await authxi.createLoginRedirect({ stepUp: true, reason: 'Change payout account', returnTo: '/payouts' });
// after handleCallback:
if (!verifiedWithin(claims, 300)) return res.status(403).send('Confirm it is you first.');
```

## Webhooks

Add an endpoint in the dashboard (Settings, Webhooks) and choose its events. authxi sends a signed JSON `POST` for each
one, with the header `authxi-signature: t=<unix seconds>, v1=<hex>`, where `v1` is the HMAC-SHA256 of
`<t>.<raw body>` keyed with the endpoint's signing secret. Check it against the raw body, before parsing, and refuse
timestamps more than 5 minutes off:

```ts
import crypto from 'node:crypto';
import express from 'express';

const app = express();

app.post('/webhooks/authxi', express.raw({ type: 'application/json' }), (req, res) => {
  const header = req.header('authxi-signature') ?? '';
  const parts = Object.fromEntries(header.split(',').map((p) => p.trim().split('=')));
  const fresh = Math.abs(Date.now() / 1000 - Number(parts.t)) <= 300;
  const expected = crypto
    .createHmac('sha256', process.env.AUTHXI_WEBHOOK_SECRET!)
    .update(`${parts.t}.${req.body.toString('utf8')}`)
    .digest('hex');
  const valid =
    fresh &&
    typeof parts.v1 === 'string' &&
    parts.v1.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(parts.v1), Buffer.from(expected));
  if (!valid) return res.status(400).send('Bad signature');

  const event = JSON.parse(req.body.toString('utf8'));
  // Handle event.type here, once per event.id: an event can arrive more than once.
  res.sendStatus(204);
});
```

The events, their payloads and the retry schedule are in [authxi.com/docs](https://authxi.com/docs).

## This repository

The packages are in `packages/`. To build and test them:

```sh
npm install
npm run typecheck
npm test
npm run build             # dist/ for the three packages, plus dist/cdn/authxi.js for @authxi/js
npm run check:packages    # what npm would publish for each (after the build)
```

Packages use each other's TypeScript sources through the `@authxi/source` export condition
(`customConditions` in `tsconfig.base.json`, `resolve.conditions` in the Vitest configs). Apps that install the
packages from npm get `dist/`.

This repository is a mirror of authxi's main repository: see [CONTRIBUTING.md](CONTRIBUTING.md). Releases are
published to npm from here with [provenance](https://docs.npmjs.com/generating-provenance-statements), and the
`<script>` build goes to `cdn.authxi.com`. Security issues: [SECURITY.md](SECURITY.md).

License: [MIT](LICENSE).
