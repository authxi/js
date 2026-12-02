# Contributing

This repository is a mirror. The SDKs are developed in authxi's main repository and copied here on every change, so
commits here only come from that sync.

- **Issues** are welcome here: bugs, questions and feature requests.
- **Pull requests** are welcome too. A maintainer reviews it here and applies the change upstream; it then arrives in
  the next sync with you credited, and the pull request is closed.
- For security issues, see [SECURITY.md](SECURITY.md).

To work on the packages:

```sh
npm install
npm run typecheck
npm test
npm run build
npm run check:packages   # what npm would publish, after the build
```

Versions and changelogs are managed upstream, so leave `version` fields and `CHANGELOG.md` files as they are.
