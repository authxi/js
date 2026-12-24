<p>
  <a href="https://authxi.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-dark.svg" />
      <img src="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-light.svg" alt="authxi" width="160" />
    </picture>
  </a>
</p>

# @authxi/js

Browser SDK for [authxi](https://authxi.com), an OpenID Connect provider that signs users in with Google, Apple or
email. It runs the authorization code flow with PKCE, keeps the page the user started from, and verifies ID tokens with
WebCrypto. The helpers (`verifyIdToken`, `discover`, `safeReturnTo`) also run in Node 20+.

```sh
npm install @authxi/js
```

```ts
import { createAuthxi } from '@authxi/js';

const authxi = createAuthxi({
  issuer: 'https://acme.authxi.com',
  clientId: 'app_...',
  redirectUri: `${location.origin}/auth/callback`,
});

await authxi.login({ returnTo: '/billing' });

// On /auth/callback
const { user, returnTo } = await authxi.handleRedirect();
```

Without a bundler:

```html
<script src="https://cdn.authxi.com/authxi.js"></script>
<script>
  const authxi = Authxi.createAuthxi({
    issuer: 'https://acme.authxi.com',
    clientId: 'app_...',
    redirectUri: location.origin + '/auth/callback',
  });
</script>
```

Documentation: [github.com/authxi/js](https://github.com/authxi/js#readme). License: MIT.
