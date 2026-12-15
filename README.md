# sritterkh/oauth-test-kit

**Test doubles for applications and framework integrations using sritterkh/oauth-client and sritterkh/openid-connect — including an in-process OpenID Provider.**

[![CI](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-oauth-oidc/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/oauth-test-kit.svg)](https://packagist.org/packages/sritterkh/oauth-test-kit)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/oauth-test-kit/php.svg)](https://packagist.org/packages/sritterkh/oauth-test-kit)
[![License](https://img.shields.io/packagist/l/sritterkh/oauth-test-kit.svg)](LICENSE)

Part of [php-oauth-oidc](https://github.com/sritterkh/php-oauth-oidc). For tests only — never use it in production.

> [!NOTE]
> This is a read-only split of the php-oauth-oidc monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-oauth-oidc).

## Installation

```bash
composer require --dev sritterkh/oauth-test-kit
```

## End-to-end tests with the in-process provider

`FakeOpenIdProvider` is a PSR-18 client that answers like a strict OpenID Provider: discovery, JWKS, PAR, token
(authorization code with PKCE, refresh, client credentials, device code, token exchange, JWT bearer), device
authorization (`approveDevice()`, `denyDevice()`), UserInfo, revocation and introspection. Redirect URIs, PKCE verifiers,
single-use codes and client authentication (secrets and JWT assertions) are checked. `authorize()` plays the user
agent and the login page.

```php
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OAuthTestKit\TestEnvironment;

$provider = new FakeOpenIdProvider('https://op.test');
$provider->registerClient('website', secret: 'a-secret-of-at-least-32-bytes-....', redirectUris: ['https://rp.test/callback']);
$provider->addUser('alice', ['email' => 'alice@example.org', 'email_verified' => true]);
$provider->achieveAcr('phr');                       // optional

$test = new TestEnvironment($provider, $provider->clock);
$rp = RelyingParty::create($configuration, $test->environment);

$redirect = $rp->authorize();
$callbackUrl = $provider->authorize($redirect->url);     // or $provider->deny($redirect->url)
// dispatch $callbackUrl to your framework's callback route and assert the logged-in user
```

## Other doubles

| Class | Purpose |
|---|---|
| `TestEnvironment` | An `Environment` built from the doubles below; all remain accessible for assertions |
| `Http\MockHttpClient` | Replays queued responses in order, records requests |
| `Http\RoutingHttpClient` | Answers by method and URL, records requests |
| `Cache\ArrayCache` | PSR-16 cache recording TTLs |
| `Clock\FrozenClock` | PSR-20 clock you can advance |
| `Token\TokenFactory` | Issues signed or encrypted JWTs and ID tokens with generated keys |

## License

MIT, see [LICENSE](LICENSE).
