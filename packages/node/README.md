<p>
  <a href="https://authxi.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-dark.svg" />
      <img src="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-light.svg" alt="authxi" width="160" />
    </picture>
  </a>
</p>

# @authxi/node

Server-side sign-in for [authxi](https://authxi.com), an OpenID Connect provider that signs users in with Google: the
login redirect with a signed transaction cookie, the callback, the logout URL, ID token verification and Express
middleware. Node 20+, no dependencies besides `@authxi/js`.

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

Documentation: [github.com/authxi/js](https://github.com/authxi/js#readme). License: MIT.
