# @authxi/react

React bindings for [authxi](https://authxi.com), an OpenID Connect provider that signs users in with Google:
`<AuthxiProvider>`, `useAuth()`, `<RequireAuth>`, `<SignInButton>`, `<UserButton>`, `<SignedIn>` and `<SignedOut>`.
Works with React 18 and 19.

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
