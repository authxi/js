# @authxi/js

## 0.1.1

### Patch Changes

- cd6f852: The `prompt` option's description now says what authxi does: `login` and `select_account` skip an existing authxi session and show the sign-in again, and `none` shows nothing and returns an error instead. `login` doesn't force a new Google sign-in.
- ba92df9: Sign in with Apple: the ID token's `idp` and `AuthxiUser.provider` can be `"apple"`, and `amr` starts with `["apple"]` for a session started with Apple. The claim descriptions and the READMEs say so. No change in behaviour.
