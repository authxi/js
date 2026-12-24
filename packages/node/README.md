<p>
  <a href="https://authxi.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-dark.svg" />
      <img src="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-light.svg" alt="authxi" width="160" />
    </picture>
  </a>
</p>

# @authxi/node

Server-side sign-in for [authxi](https://authxi.com), an OpenID Connect provider that signs users in with Google, Apple
or email: the login redirect with a signed transaction cookie, the callback, the logout URL, ID token verification and
Express middleware. Node 20+, no dependencies besides `@authxi/js`.

```sh
npm install @authxi/node
```

```ts
import { createAuthxiServer, expressAuthxi } from '@authxi/node';

const authxi = createAuthxiServer({
  issuer: 'https://acme.authxi.com',
  clientId: process.env.AUTHXI_CLIENT_ID!,
  clientSecret: process.env.AUTHXI_CLIENT_SECRET,
  redirectUri: 'https://app.acme.com/auth/callback',
  cookieSecret: process.env.AUTHXI_COOKIE_SECRET!, // at least 32 characters
});

app.use(
  expressAuthxi(authxi, {
    onSignIn(req, res, { user, returnTo }) {
      req.session.user = { id: user.id, email: user.email };
      res.redirect(returnTo);
    },
  }),
);
```

## Sign out of every app (back-channel logout)

When an authxi session ends (the person signs out of any app in the workspace, or an admin revokes the session),
authxi sends a signed logout token to each app's back-channel logout URL. `expressAuthxi` serves it at
`POST /auth/backchannel-logout`: it verifies the token (OpenID Connect Back-Channel Logout 1.0), records the session as
ended and answers 200, or 400 for an invalid token. No body parser is needed.

In the authxi dashboard, open the application's settings and set "Back-channel logout URL" to
`https://app.acme.com/auth/backchannel-logout`.

Keep the `sid` from sign-in and end your session once authxi has ended it:

```ts
// In the expressAuthxi options
onSignIn(req, res, { user, sid, returnTo }) {
  req.session.user = { id: user.id, sid };
  res.redirect(returnTo);
},

// After the session middleware, before your routes
app.use(async (req, res, next) => {
  if (await authxi.isSessionEnded(req.session.user?.sid)) return req.session.destroy(() => res.redirect('/login'));
  next();
});
```

Without `expressAuthxi`, mount the handler yourself with `app.post('/auth/backchannel-logout', backchannelLogout(authxi))`,
or in a fetch-style route:

```ts
export async function POST(request: Request) {
  const { status, headers, body } = await authxi.handleBackchannelLogout(await request.text());
  return new Response(body || null, { status, headers });
}
```

`onBackchannelLogout(logout)` (or `onLogout` on `backchannelLogout`) gets `{ sid, sub, jti }`, for example to delete
your stored sessions with that `sid`. `authxi.verifyLogoutToken(token)` verifies a token on its own.

Ended sessions and used token IDs are kept in memory by default, per process. With more than one instance, pass a
shared store:

```ts
const authxi = createAuthxiServer({
  // ...
  endedSessionStore: {
    markEnded: async (sid, ttlSec) => void (await redis.set(`authxi:ended:${sid}`, '1', { EX: ttlSec })),
    isEnded: async (sid) => (await redis.exists(`authxi:ended:${sid}`)) === 1,
    rememberJti: async (jti, ttlSec) => (await redis.set(`authxi:jti:${jti}`, '1', { NX: true, EX: ttlSec })) === 'OK',
  },
  endedSessionTtlSec: 30 * 24 * 60 * 60, // at least your session lifetime (the default)
});
```

Documentation: [github.com/authxi/js](https://github.com/authxi/js#readme). License: MIT.
