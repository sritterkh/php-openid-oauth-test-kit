# Changelog

All notable changes to `sritterkh/oauth-test-kit` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

Released because `sritterkh/oauth-client` 1.3.0 is required; no changes of its own.

## [1.1.0] - 2026-12-29

### Added

- `FakeOpenIdProvider::issueJwtAccessTokens()` (access tokens as JWT with claims per subject) and
  `addUserInfoClaims()` (claims only the UserInfo endpoint returns).

## [1.0.0] - 2026-12-28

First stable release.

### Added

- `FakeOpenIdProvider`: in-process OpenID Provider with discovery, JWKS, authorization (as user agent), token,
  UserInfo, revocation, introspection, registration and end session endpoints; strict checks of redirect URIs, PKCE,
  single-use codes and client authentication.
- Pushed authorization requests, request objects (by value, by reference, pushed), DPoP, simulated mutual TLS,
  logout tokens, session management metadata, all grants of `sritterkh/oauth-client`.
- `TestEnvironment`, `MockHttpClient`, `RoutingHttpClient`, `ArrayCache`, `FrozenClock` and `TokenFactory`.

[1.0.0]: https://github.com/sritterkh/php-openid/releases/tag/v1.0.0
