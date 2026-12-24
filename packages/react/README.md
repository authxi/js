<p>
  <a href="https://authxi.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-dark.svg" />
      <img src="https://authxi.com/brand/Logo-Horizontal/authxi-logo-horizontal-colour-on-light.svg" alt="authxi" width="160" />
    </picture>
  </a>
</p>

# @authxi/react

React bindings for [authxi](https://authxi.com), an OpenID Connect provider that signs users in with Google, Apple or
email: `<AuthxiProvider>`, `useAuth()`, `<RequireAuth>`, `<SignInButton>`, `<UserButton>`, `<SignedIn>` and
`<SignedOut>`. Works with React 18 and 19.

```sh
npm install @authxi/react
```

```tsx
import { AuthxiProvider, RequireAuth, SignInButton, useAuth } from '@authxi/react';

<AuthxiProvider issuer="https://acme.authxi.com" clientId="app_..." redirectUri={`${location.origin}/auth/callback`}>
  <RequireAuth fallback={<Spinner />}>
    <App />
  </RequireAuth>
</AuthxiProvider>;

const { user, isAuthenticated, login, logout } = useAuth();
```

Documentation: [github.com/authxi/js](https://github.com/authxi/js#readme). License: MIT.
