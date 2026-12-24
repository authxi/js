# @authxi/node

## 0.2.0

### Minor Changes

- Back-channel logout: `expressAuthxi` serves `POST /auth/backchannel-logout` and records the authxi session as ended, `isSessionEnded(sid)` tells your app to end its own session, and the sign-in result carries `sid`. Also `backchannelLogout()`, `handleBackchannelLogout()`, `verifyLogoutToken()` and a replaceable `endedSessionStore`.

### Patch Changes

- cd6f852: The `prompt` option's description now says what authxi does: `login` and `select_account` skip an existing authxi session and show the sign-in again, and `none` shows nothing and returns an error instead. `login` doesn't force a new Google sign-in.
- ba92df9: Sign in with Apple: the ID token's `idp` and `AuthxiUser.provider` can be `"apple"`, and `amr` starts with `["apple"]` for a session started with Apple. The claim descriptions and the READMEs say so. No change in behaviour.
- Updated dependencies [cd6f852]
- Updated dependencies [ba92df9]
  - @authxi/js@0.1.1
