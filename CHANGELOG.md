# Changelog

All notable changes to `sritterkh/oauth-test-kit` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `FakeOpenIdProvider`: simulated mutual TLS (`withClientCertificate()`, `registerClientCertificate()`), mTLS endpoint
  aliases, `tls_client_auth`, certificate-bound access tokens.
- `FakeOpenIdProvider`: DPoP proofs at token and UserInfo endpoint, `dpop_jkt` code binding, DPoP-bound access and
  refresh tokens, `requireDpopNonce()`, received proofs in `$dpopProofs`.
- `FakeOpenIdProvider`: request objects by value, by reference (`fetchRequestObjectsWith()`) and pushed, recorded in
  `$requestObjects`; `requireSignedRequestObjects()`.
- `FakeOpenIdProvider`: end session endpoint (`endSession()`), logout tokens (`logoutToken()`), dynamic registration,
  `session_state`, check session iframe metadata.
- `FakeOpenIdProvider`: client credentials, device authorization (`approveDevice()`, `denyDevice()`, `slow_down`),
  token exchange, JWT bearer grant and authorization details.
- `TestEnvironment`, `MockHttpClient`, `RoutingHttpClient`, `ArrayCache`, `FrozenClock` and `TokenFactory`.
- `FakeOpenIdProvider`: in-process OpenID Provider with discovery, JWKS, authorization (as user agent and login page),
  token (authorization code with PKCE, refresh), UserInfo, revocation and introspection endpoints; strict checks of
  redirect URI, PKCE verifier, single-use codes and client authentication incl. JWT assertions.
- `FakeOpenIdProvider` supports pushed authorization requests, optionally as requirement.
