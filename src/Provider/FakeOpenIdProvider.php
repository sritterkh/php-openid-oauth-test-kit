<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Provider;

use Closure;
use LogicException;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\OAuthTestKit\Clock\FrozenClock;
use Sritterkh\OAuthTestKit\Http\RoutingHttpClient;
use Sritterkh\OAuthTestKit\Token\TokenFactory;
use stdClass;

/**
 * An in-process OpenID Provider for end-to-end tests, used as PSR-18 HTTP client of the relying party.
 *
 * It checks requests like a strict provider (redirect URI, PKCE verifier, client authentication incl. JWT
 * assertions, single-use codes and pushed request URIs) and issues signed tokens. {@see authorize()} plays the role of the user agent and the
 * login page: it takes the authorization URL and returns the callback URL.
 *
 *     $provider = new FakeOpenIdProvider();
 *     $provider->registerClient('rp', secret: 'secret', redirectUris: ['https://rp.test/callback']);
 *     $provider->addUser('alice', ['email' => 'alice@example.org']);
 *     $test = new TestEnvironment($provider, $provider->clock);
 */
final class FakeOpenIdProvider implements ClientInterface
{
    /** Carries the presented client certificate from {@see withClientCertificate()} clients. */
    public const CERTIFICATE_HEADER = 'X-Fake-Client-Certificate';

    public readonly TokenFactory $tokens;
    public readonly FrozenClock $clock;

    /** @var list<RequestInterface> */
    public array $requests = [];

    /** @var array<string, array{secret: string|null, redirect_uris: list<string>, keys: JwkSet|null}> */
    private array $clients = [];

    /** @var array<string, array<string, mixed>> */
    private array $users = [];

    /** @var array<string, array{client_id: string, redirect_uri: string, code_challenge: string, nonce: string|null, scope: string, sub: string, auth_time: int, expires: int, authorization_details: string|null, dpop_jkt: string|null}> */
    private array $codes = [];

    /** @var array<string, array{client_id: string, sub: string, scope: string, exp: int, jkt?: string|null, x5t?: string|null}> */
    private array $accessTokens = [];

    /** @var array<string, array{client_id: string, sub: string, scope: string, auth_time: int, jkt?: string|null}> */
    private array $refreshTokens = [];

    /** @var array<string, true> */
    private array $usedAssertionIds = [];

    /** @var array<string, array{client_id: string, parameters: array<string, string>, expires: int, signed: bool}> */
    private array $pushedRequests = [];

    /** @var array<string, array{client_id: string, user_code: string, scope: string, authorization_details: string|null, expires: int, interval: int, last_poll: int|null, status: string, sub: string|null}> */
    private array $deviceCodes = [];

    /** @var list<array<string, mixed>> token exchange requests received, with all audiences and resources */
    public array $tokenExchanges = [];

    /** @var array<string, list<string>> post-logout redirect URIs per client */
    private array $postLogoutRedirectUris = [];

    /** @var list<array<string, string>> RP-initiated logout requests received */
    public array $endSessionRequests = [];

    private ?string $registrationToken = null;

    private bool $requirePushedAuthorizationRequests = false;

    private bool $requireSignedRequestObjects = false;

    /** The nonce DPoP proofs must carry, if any (RFC 9449, section 8). */
    private ?string $dpopNonce = null;

    /** Thumbprint of the DPoP key of the token request being processed. */
    private ?string $requestJkt = null;

    /** @var array<string, true> */
    private array $usedProofIds = [];

    /** @var array<string, string> certificate thumbprints (x5t#S256) of clients using mutual TLS */
    private array $clientCertificates = [];

    /** Thumbprint of the certificate presented with the current request (on an mTLS endpoint). */
    private ?string $presentedCertificate = null;

    /** @var list<array<string, mixed>> claims of the DPoP proofs received */
    public array $dpopProofs = [];

    /** @var (Closure(string): ?string)|null fetches request objects passed by reference */
    private ?Closure $requestObjectFetcher = null;

    /** @var list<array{header: array<string, mixed>, claims: array<string, mixed>}> request objects received (RFC 9101) */
    public array $requestObjects = [];

    /** @var array<string, mixed> */
    private array $metadataOverrides = [];

    private SignatureAlgorithm $signingAlgorithm = SignatureAlgorithm::ES256;
    private ?string $acr = null;

    /** @var array<string, array<string, mixed>>|null claims of JWT access tokens by subject; null: opaque access tokens */
    private ?array $accessTokenClaims = null;

    /** @var array<string, array<string, mixed>> claims only the UserInfo endpoint returns, by subject */
    private array $userInfoClaims = [];
    private int $counter = 0;

    public function __construct(public readonly string $issuer = 'https://op.test', ?FrozenClock $clock = null)
    {
        $this->tokens = new TokenFactory();
        $this->clock = $clock ?? new FrozenClock();
    }

    /**
     * @param list<string> $redirectUris
     * @param JwkSet|null  $keys public keys for private_key_jwt
     */
    public function registerClient(string $clientId, ?string $secret = null, array $redirectUris = [], ?JwkSet $keys = null): self
    {
        $this->clients[$clientId] = ['secret' => $secret, 'redirect_uris' => $redirectUris, 'keys' => $keys];

        return $this;
    }

    /**
     * Registers the certificate of a client for "tls_client_auth" (RFC 8705, section 2).
     *
     * @param string $thumbprint the SHA-256 thumbprint of the certificate (x5t#S256)
     */
    public function registerClientCertificate(string $clientId, string $thumbprint): self
    {
        $this->clientCertificates[$clientId] = $thumbprint;

        return $this;
    }

    /**
     * An HTTP client that presents a client certificate to the provider, standing in for a mutual TLS connection.
     */
    public function withClientCertificate(string $thumbprint): ClientInterface
    {
        $provider = $this;

        return new class ($provider, $thumbprint) implements ClientInterface {
            public function __construct(private readonly FakeOpenIdProvider $provider, private readonly string $thumbprint) {}

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                return $this->provider->sendRequest($request->withHeader(FakeOpenIdProvider::CERTIFICATE_HEADER, $this->thumbprint));
            }
        };
    }

    /**
     * @param array<string, mixed> $claims user claims returned in ID tokens (profile scope) and UserInfo
     */
    public function addUser(string $subject, array $claims = []): self
    {
        $this->users[$subject] = ['sub' => $subject] + $claims;

        return $this;
    }

    /**
     * Claims only the UserInfo endpoint returns, not the ID token.
     *
     * @param array<string, mixed> $claims
     */
    public function addUserInfoClaims(string $subject, array $claims): self
    {
        $this->userInfoClaims[$subject] = $claims + ($this->userInfoClaims[$subject] ?? []);

        return $this;
    }

    /**
     * Issues access tokens as JWTs (RFC 9068, "typ": "at+jwt") signed with the keys of the provider, with additional
     * claims per subject, e.g. roles that only the access token carries.
     *
     * @param array<string, array<string, mixed>> $claimsBySubject
     */
    public function issueJwtAccessTokens(array $claimsBySubject = []): self
    {
        $this->accessTokenClaims = $claimsBySubject;

        return $this;
    }

    /**
     * @param array<string, mixed> $overrides null removes a member
     */
    public function withMetadata(array $overrides): self
    {
        $this->metadataOverrides = $overrides + $this->metadataOverrides;

        return $this;
    }

    /**
     * Rejects authorization requests that were not pushed (RFC 9126, section 5).
     */
    public function requirePushedAuthorizationRequests(bool $require = true): self
    {
        $this->requirePushedAuthorizationRequests = $require;

        return $this;
    }

    /**
     * Rejects authorization requests without a signed request object (RFC 9101, section 10.5).
     */
    public function requireSignedRequestObjects(bool $require = true): self
    {
        $this->requireSignedRequestObjects = $require;

        return $this;
    }

    /**
     * Requires DPoP proofs to carry this nonce; requests without it get "use_dpop_nonce" (RFC 9449, sections 8 and 9).
     */
    public function requireDpopNonce(?string $nonce): self
    {
        $this->dpopNonce = $nonce;

        return $this;
    }

    /**
     * How the provider fetches request objects passed by reference ("request_uri" that is no PAR URN), e.g. from a
     * {@see \Sritterkh\OAuth\Jar\CacheRequestObjectPublisher}.
     *
     * @param Closure(string): ?string $fetcher
     */
    public function fetchRequestObjectsWith(Closure $fetcher): self
    {
        $this->requestObjectFetcher = $fetcher;

        return $this;
    }

    public function signWith(SignatureAlgorithm $algorithm): self
    {
        $this->signingAlgorithm = $algorithm;

        return $this;
    }

    /**
     * The authentication context class the next logins achieve.
     */
    public function achieveAcr(?string $acr): self
    {
        $this->acr = $acr;

        return $this;
    }

    /**
     * @return array<string, mixed>
     */
    public function metadata(): array
    {
        return array_filter($this->metadataOverrides + [
            'issuer' => $this->issuer,
            'authorization_endpoint' => $this->issuer . '/authorize',
            'token_endpoint' => $this->issuer . '/token',
            'userinfo_endpoint' => $this->issuer . '/userinfo',
            'jwks_uri' => $this->issuer . '/jwks',
            'revocation_endpoint' => $this->issuer . '/revoke',
            'pushed_authorization_request_endpoint' => $this->issuer . '/par',
            'require_pushed_authorization_requests' => $this->requirePushedAuthorizationRequests,
            'request_parameter_supported' => true,
            'request_uri_parameter_supported' => true,
            'require_signed_request_object' => $this->requireSignedRequestObjects,
            'request_object_signing_alg_values_supported' => ['ES256', 'PS256', 'RS256', 'EdDSA', 'HS256'],
            'dpop_signing_alg_values_supported' => ['ES256', 'PS256', 'EdDSA', 'RS256'],
            'tls_client_certificate_bound_access_tokens' => true,
            'mtls_endpoint_aliases' => [
                'token_endpoint' => $this->issuer . '/mtls/token',
                'pushed_authorization_request_endpoint' => $this->issuer . '/mtls/par',
                'userinfo_endpoint' => $this->issuer . '/mtls/userinfo',
                'revocation_endpoint' => $this->issuer . '/mtls/revoke',
                'introspection_endpoint' => $this->issuer . '/mtls/introspect',
            ],
            'introspection_endpoint' => $this->issuer . '/introspect',
            'device_authorization_endpoint' => $this->issuer . '/device',
            'end_session_endpoint' => $this->issuer . '/logout',
            'registration_endpoint' => $this->issuer . '/register',
            'check_session_iframe' => $this->issuer . '/check-session',
            'frontchannel_logout_supported' => true,
            'frontchannel_logout_session_supported' => true,
            'backchannel_logout_supported' => true,
            'backchannel_logout_session_supported' => true,
            'authorization_details_types_supported' => ['payment_initiation', 'account_information'],
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query', 'form_post'],
            'grant_types_supported' => [
                'authorization_code', 'refresh_token', 'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code',
                'urn:ietf:params:oauth:grant-type:token-exchange', 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            ],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['ES256', 'PS256', 'RS256', 'EdDSA'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt', 'tls_client_auth', 'none'],
            'token_endpoint_auth_signing_alg_values_supported' => ['ES256', 'PS256', 'RS256', 'EdDSA', 'HS256', 'HS512'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
            'claims_parameter_supported' => true,
            'prompt_values_supported' => ['none', 'login', 'consent', 'select_account', 'create'],
            'acr_values_supported' => ['phr', 'phrh'],
            'scopes_supported' => ['openid', 'profile', 'email', 'offline_access'],
        ], static fn(mixed $value): bool => $value !== null);
    }

    /**
     * Plays user agent and login page: validates the authorization request, logs the user in and returns the
     * callback URL with code, state and iss.
     */
    public function authorize(string $authorizationUrl, ?string $subject = null): string
    {
        [$parameters, $pushed, $signed] = $this->resolveRequest($authorizationUrl);

        $clientId = $parameters['client_id'] ?? '';
        $client = $this->clients[$clientId] ?? throw new LogicException('Unknown client.');
        $redirectUri = $parameters['redirect_uri'] ?? '';
        if (!\in_array($redirectUri, $client['redirect_uris'], true)) {
            throw new LogicException(\sprintf('The redirect URI "%s" is not registered.', $redirectUri));
        }
        if (!$pushed && $this->requirePushedAuthorizationRequests) {
            return $this->callback($redirectUri, ['error' => 'invalid_request', 'error_description' => 'Pushed authorization requests are required.', 'state' => $parameters['state'] ?? '', 'iss' => $this->issuer]);
        }
        if (!$signed && $this->requireSignedRequestObjects) {
            return $this->callback($redirectUri, ['error' => 'invalid_request', 'error_description' => 'A signed request object is required.', 'state' => $parameters['state'] ?? '', 'iss' => $this->issuer]);
        }
        if (($parameters['response_type'] ?? null) !== 'code') {
            throw new LogicException('Only response_type=code is supported.');
        }
        if (($parameters['code_challenge_method'] ?? null) !== 'S256' || !isset($parameters['code_challenge'])) {
            return $this->callback($redirectUri, ['error' => 'invalid_request', 'error_description' => 'PKCE with S256 is required.', 'state' => $parameters['state'] ?? '']);
        }

        $subject ??= array_key_first($this->users) ?? throw new LogicException('No user registered.');
        $code = $this->id('code');
        $this->codes[$code] = [
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'code_challenge' => $parameters['code_challenge'],
            'nonce' => $parameters['nonce'] ?? null,
            'scope' => $parameters['scope'] ?? '',
            'sub' => $subject,
            'auth_time' => $this->clock->now()->getTimestamp(),
            'expires' => $this->clock->now()->getTimestamp() + 60,
            'authorization_details' => $parameters['authorization_details'] ?? null,
            'dpop_jkt' => $parameters['dpop_jkt'] ?? null,
        ];

        return $this->callback($redirectUri, ['code' => $code, 'state' => $parameters['state'] ?? '', 'iss' => $this->issuer, 'session_state' => hash('sha256', $clientId . 'sid-' . $subject) . '.salt']);
    }

    /**
     * Plays a user who declines: returns the callback URL with an error.
     */
    public function deny(string $authorizationUrl, string $error = 'access_denied'): string
    {
        [$parameters] = $this->resolveRequest($authorizationUrl);

        return $this->callback($parameters['redirect_uri'] ?? '', ['error' => $error, 'state' => $parameters['state'] ?? '', 'iss' => $this->issuer]);
    }

    /**
     * The parameters of an authorization request, resolving (and consuming) a pushed request URI and request objects.
     *
     * @return array{0: array<string, string>, 1: bool, 2: bool} the parameters, whether they were pushed and signed
     */
    private function resolveRequest(string $authorizationUrl): array
    {
        $parameters = self::query($authorizationUrl);
        $requestUri = $parameters['request_uri'] ?? null;
        if ($requestUri !== null && str_starts_with($requestUri, 'urn:ietf:params:oauth:request_uri:')) {
            $request = $this->pushedRequests[$requestUri] ?? throw new LogicException('The request_uri is unknown or was already used.');
            unset($this->pushedRequests[$requestUri]);
            if ($request['client_id'] !== ($parameters['client_id'] ?? null) || $request['expires'] <= $this->clock->now()->getTimestamp()) {
                throw new LogicException('The request_uri belongs to another client or has expired.');
            }

            return [$request['parameters'], true, $request['signed']];
        }

        if ($requestUri !== null) {
            $fetcher = $this->requestObjectFetcher ?? throw new LogicException('No request object fetcher is configured.');
            $parameters['request'] = $fetcher($requestUri) ?? throw new LogicException('The request object could not be fetched.');
        }
        if (isset($parameters['request'])) {
            [$resolved, $signed] = $this->requestObjectParameters($parameters['request'], $parameters['client_id'] ?? '');

            return [$resolved, false, $signed];
        }

        return [$parameters, false, false];
    }

    /**
     * Validates a request object (RFC 9101, section 6) and returns its parameters, which replace all others.
     *
     * @return array{array<string, string>, bool} the parameters and whether the object was signed
     */
    private function requestObjectParameters(string $requestObject, string $clientId): array
    {
        $client = $this->clients[$clientId] ?? throw new LogicException('Unknown client.');
        [$encodedHeader, $encodedPayload] = explode('.', $requestObject) + ['', ''];
        $decoded = json_decode(Base64Url::decode($encodedHeader), true);
        if (!\is_array($decoded)) {
            throw new LogicException('The request object is malformed.');
        }
        $header = [];
        foreach ($decoded as $name => $value) {
            $header[(string) $name] = $value;
        }

        $signed = ($header['alg'] ?? null) !== 'none';
        if ($signed) {
            $algorithm = SignatureAlgorithm::fromHeader($header);
            $keys = $algorithm->isSymmetric()
                ? ($client['secret'] === null ? null : new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($client['secret'])])))
                : $client['keys'];
            $claims = new WebTokenJwsVerifier()->verify($requestObject, $keys ?? throw new LogicException('The client has no keys for the request object.'), [$algorithm])->claims();
        } else {
            $claims = json_decode(Base64Url::decode($encodedPayload), true);
            $claims = \is_array($claims) ? $claims : throw new LogicException('The request object is malformed.');
        }
        /** @var array<string, mixed> $claims */
        $this->requestObjects[] = ['header' => $header, 'claims' => $claims];

        if (($claims['iss'] ?? null) !== $clientId || ($claims['aud'] ?? null) !== $this->issuer || ($claims['client_id'] ?? null) !== $clientId
            || !\is_int($claims['exp'] ?? null) || $claims['exp'] <= $this->clock->now()->getTimestamp()) {
            throw new LogicException('The request object has an invalid iss, aud, client_id or exp.');
        }
        unset($claims['iss'], $claims['aud'], $claims['exp'], $claims['iat'], $claims['nbf'], $claims['jti']);
        foreach ($claims as $name => $value) {
            if (\is_array($value) || \is_int($value)) {
                $claims[$name] = \is_int($value) ? (string) $value : json_encode($value, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
            }
        }

        return [self::strings($claims), $signed];
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $path = (string) $request->getUri()->withQuery('');

        // Mutual TLS endpoints (RFC 8705, section 5) see the certificate; the regular ones do not.
        $this->presentedCertificate = null;
        if (str_starts_with($path, $this->issuer . '/mtls/')) {
            $this->presentedCertificate = $request->getHeaderLine(self::CERTIFICATE_HEADER);
            if ($this->presentedCertificate === '') {
                return RoutingHttpClient::response(400, ['error' => 'invalid_request', 'error_description' => 'No client certificate was presented.']);
            }
            $path = $this->issuer . substr($path, \strlen($this->issuer . '/mtls'));
        }

        return match (strtoupper($request->getMethod()) . ' ' . $path) {
            'GET ' . $this->issuer . '/.well-known/openid-configuration' => RoutingHttpClient::response(200, $this->metadata()),
            'GET ' . $this->issuer . '/jwks' => RoutingHttpClient::response(200, $this->tokens->publicKeys()->toArray()),
            'POST ' . $this->issuer . '/token' => $this->token($request),
            'POST ' . $this->issuer . '/par' => $this->pushAuthorizationRequest($request),
            'POST ' . $this->issuer . '/device' => $this->deviceAuthorization($request),
            'POST ' . $this->issuer . '/register' => $this->register($request),
            'GET ' . $this->issuer . '/userinfo' => $this->userInfo($request),
            'POST ' . $this->issuer . '/revoke' => $this->revoke($request),
            'POST ' . $this->issuer . '/introspect' => $this->introspect($request),
            default => RoutingHttpClient::response(404, ''),
        };
    }

    /**
     * RFC 9126, section 2.
     */
    private function pushAuthorizationRequest(RequestInterface $request): ResponseInterface
    {
        $parameters = self::form($request);
        $clientId = $this->authenticateClient($request, $parameters);
        if ($clientId === null) {
            return self::error(401, 'invalid_client');
        }
        unset($parameters['client_secret'], $parameters['client_assertion'], $parameters['client_assertion_type']);
        $parameters['client_id'] = $clientId;

        $signed = false;
        if (isset($parameters['request'])) {
            try {
                [$parameters, $signed] = $this->requestObjectParameters($parameters['request'], $clientId);
            } catch (LogicException|JoseException) {
                return self::error(400, 'invalid_request_object');
            }
        }

        if (isset($parameters['request_uri']) || ($parameters['response_type'] ?? null) !== 'code' || !\in_array($parameters['redirect_uri'] ?? '', $this->clients[$clientId]['redirect_uris'] ?? [], true)) {
            return self::error(400, 'invalid_request');
        }

        $requestUri = 'urn:ietf:params:oauth:request_uri:' . $this->id('par');
        $this->pushedRequests[$requestUri] = ['client_id' => $clientId, 'parameters' => $parameters, 'expires' => $this->clock->now()->getTimestamp() + 60, 'signed' => $signed];

        return RoutingHttpClient::response(201, ['request_uri' => $requestUri, 'expires_in' => 60], ['Cache-Control' => 'no-store']);
    }

    private function token(RequestInterface $request): ResponseInterface
    {
        $parameters = self::form($request);
        $clientId = $this->authenticateClient($request, $parameters);
        if ($clientId === null) {
            return self::error(401, 'invalid_client');
        }

        $this->requestJkt = null;
        if ($request->hasHeader('DPoP')) {
            $jkt = $this->verifyDpopProof($request->getHeaderLine('DPoP'), 'POST', $this->issuer . '/token', null);
            if ($jkt === 'use_dpop_nonce') {
                return RoutingHttpClient::response(400, ['error' => 'use_dpop_nonce', 'error_description' => 'Authorization server requires nonce in DPoP proof'], ['DPoP-Nonce' => (string) $this->dpopNonce, 'Cache-Control' => 'no-store']);
            }
            if ($jkt === null) {
                return self::error(400, 'invalid_dpop_proof');
            }
            $this->requestJkt = $jkt;
        }

        return match ($parameters['grant_type'] ?? null) {
            'authorization_code' => $this->redeemCode($clientId, $parameters),
            'refresh_token' => $this->refresh($clientId, $parameters),
            'client_credentials' => $this->clientCredentials($clientId, $parameters),
            'urn:ietf:params:oauth:grant-type:device_code' => $this->pollDevice($clientId, $parameters),
            'urn:ietf:params:oauth:grant-type:token-exchange' => $this->exchange($clientId, $parameters, $request),
            'urn:ietf:params:oauth:grant-type:jwt-bearer' => $this->jwtBearer($clientId, $parameters),
            default => self::error(400, 'unsupported_grant_type'),
        };
    }

    /**
     * @param array<string, string> $parameters
     */
    private function redeemCode(string $clientId, array $parameters): ResponseInterface
    {
        $code = $this->codes[$parameters['code'] ?? ''] ?? null;
        unset($this->codes[$parameters['code'] ?? '']);

        if (
            $code === null
            || $code['client_id'] !== $clientId
            || $code['redirect_uri'] !== ($parameters['redirect_uri'] ?? null)
            || $code['expires'] <= $this->clock->now()->getTimestamp()
            || Base64Url::encode(hash('sha256', $parameters['code_verifier'] ?? '', true)) !== $code['code_challenge']
            || ($code['dpop_jkt'] !== null && $code['dpop_jkt'] !== $this->requestJkt)
        ) {
            return self::error(400, 'invalid_grant');
        }

        return $this->issueTokens($clientId, $code['sub'], $code['scope'], $code['auth_time'], $code['nonce'], $code['authorization_details']);
    }

    /**
     * @param array<string, string> $parameters
     */
    private function refresh(string $clientId, array $parameters): ResponseInterface
    {
        $grant = $this->refreshTokens[$parameters['refresh_token'] ?? ''] ?? null;
        if ($grant === null || $grant['client_id'] !== $clientId || ($grant['jkt'] ?? null) !== $this->requestJkt) {
            return self::error(400, 'invalid_grant');
        }
        unset($this->refreshTokens[$parameters['refresh_token'] ?? '']);

        return $this->issueTokens($clientId, $grant['sub'], $grant['scope'], $grant['auth_time'], null);
    }

    private function issueTokens(string $clientId, string $subject, string $scope, int $authTime, ?string $nonce, ?string $authorizationDetails = null): ResponseInterface
    {
        $scopes = explode(' ', $scope);
        $now = $this->clock->now()->getTimestamp();
        $accessToken = $this->accessTokenClaims === null ? $this->id('at') : $this->tokens->sign([
            'iss' => $this->issuer,
            'sub' => $subject,
            'aud' => $this->issuer . '/api',
            'client_id' => $clientId,
            'scope' => $scope,
            'exp' => $now + 300,
            'iat' => $now,
            'jti' => $this->id('at'),
        ] + ($this->accessTokenClaims[$subject] ?? []), $this->signingAlgorithm, ['typ' => 'at+jwt']);
        $refreshToken = $this->id('rt');

        $this->accessTokens[$accessToken] = ['client_id' => $clientId, 'sub' => $subject, 'scope' => $scope, 'exp' => $now + 300, 'jkt' => $this->requestJkt, 'x5t' => $this->presentedCertificate];
        $this->refreshTokens[$refreshToken] = ['client_id' => $clientId, 'sub' => $subject, 'scope' => $scope, 'auth_time' => $authTime, 'jkt' => $this->requestJkt];

        $claims = array_filter([
            'iss' => $this->issuer,
            'sub' => $subject,
            'aud' => $clientId,
            'exp' => $now + 300,
            'iat' => $now,
            'auth_time' => $authTime,
            'nonce' => $nonce,
            'acr' => $this->acr,
            'sid' => 'sid-' . $subject,
            'at_hash' => TokenFactory::accessTokenHash($accessToken, $this->signingAlgorithm),
        ], static fn(mixed $value): bool => $value !== null);
        if (\in_array('profile', $scopes, true) || \in_array('email', $scopes, true)) {
            $claims += array_diff_key($this->users[$subject] ?? [], ['sub' => true]);
        }

        return RoutingHttpClient::response(200, array_filter([
            'access_token' => $accessToken,
            'token_type' => $this->requestJkt === null ? 'Bearer' : 'DPoP',
            'expires_in' => 300,
            'refresh_token' => $refreshToken,
            'scope' => $scope,
            'id_token' => \in_array('openid', $scopes, true) ? $this->tokens->sign($claims, $this->signingAlgorithm) : null,
            'authorization_details' => $authorizationDetails !== null ? json_decode($authorizationDetails, true) : null,
        ], static fn(mixed $value): bool => $value !== null), ['Cache-Control' => 'no-store']);
    }

    /**
     * Allows a post-logout redirect URI for a client (RP-initiated logout).
     */
    public function allowPostLogoutRedirect(string $clientId, string $uri): self
    {
        $this->postLogoutRedirectUris[$clientId][] = $uri;

        return $this;
    }

    /**
     * Requires this initial access token for dynamic client registration.
     */
    public function requireRegistrationToken(string $token): self
    {
        $this->registrationToken = $token;

        return $this;
    }

    /**
     * Plays the user agent at the end session endpoint (RP-Initiated Logout 1.0): validates the request and returns
     * the post-logout redirect URL with the state, or null if the request has no redirect URI.
     */
    public function endSession(string $logoutUrl): ?string
    {
        $parameters = self::query($logoutUrl);
        $this->endSessionRequests[] = $parameters;
        $clientId = $parameters['client_id'] ?? '';
        if (!isset($this->clients[$clientId])) {
            throw new LogicException('Unknown client.');
        }
        if (isset($parameters['id_token_hint'])) {
            $claims = new WebTokenJwsVerifier()->verify($parameters['id_token_hint'], $this->tokens->publicKeys(), [$this->signingAlgorithm])->claims();
            if (($claims['aud'] ?? null) !== $clientId) {
                throw new LogicException('The ID token hint belongs to another client.');
            }
        }
        $redirectUri = $parameters['post_logout_redirect_uri'] ?? null;
        if ($redirectUri === null) {
            return null;
        }
        if (!\in_array($redirectUri, $this->postLogoutRedirectUris[$clientId] ?? [], true)) {
            throw new LogicException(\sprintf('The post-logout redirect URI "%s" is not registered.', $redirectUri));
        }

        return isset($parameters['state']) ? $this->callback($redirectUri, ['state' => $parameters['state']]) : $redirectUri;
    }

    /**
     * A logout token as the provider would post it to a backchannel_logout_uri (Back-Channel Logout 1.0).
     *
     * @param array<string, mixed>|null $overrides claims to replace (null values remove claims)
     */
    public function logoutToken(string $clientId, ?string $subject, ?string $sessionId = null, ?array $overrides = null): string
    {
        $now = $this->clock->now()->getTimestamp();
        $claims = array_filter(($overrides ?? []) + [
            'iss' => $this->issuer,
            'aud' => $clientId,
            'iat' => $now,
            'exp' => $now + 120,
            'jti' => $this->id('lt'),
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => new stdClass()],
            'sub' => $subject,
            'sid' => $sessionId,
        ], static fn(mixed $value): bool => $value !== null);

        return $this->tokens->sign($claims, $this->signingAlgorithm, ['typ' => 'logout+jwt']);
    }

    /**
     * RFC 7591 / OpenID Connect Dynamic Client Registration 1.0.
     */
    private function register(RequestInterface $request): ResponseInterface
    {
        if ($this->registrationToken !== null && $request->getHeaderLine('Authorization') !== 'Bearer ' . $this->registrationToken) {
            return RoutingHttpClient::response(401, ['error' => 'invalid_token']);
        }
        $metadata = json_decode((string) $request->getBody(), true);
        $redirectUris = \is_array($metadata) ? ($metadata['redirect_uris'] ?? null) : null;
        if (!\is_array($metadata) || !\is_array($redirectUris) || $redirectUris === [] || array_filter($redirectUris, is_string(...)) !== $redirectUris) {
            return self::error(400, 'invalid_redirect_uri');
        }

        $clientId = $this->id('client');
        $method = \is_string($metadata['token_endpoint_auth_method'] ?? null) ? $metadata['token_endpoint_auth_method'] : 'client_secret_basic';
        $secret = \in_array($method, ['client_secret_basic', 'client_secret_post', 'client_secret_jwt'], true) ? bin2hex(random_bytes(24)) : null;
        $jwks = $metadata['jwks'] ?? null;
        $keys = \is_array($jwks) ? JwkSet::fromArray(array_filter($jwks, is_string(...), \ARRAY_FILTER_USE_KEY)) : null;
        $this->registerClient($clientId, $secret, array_values($redirectUris), $keys);
        foreach (\is_array($metadata['post_logout_redirect_uris'] ?? null) ? $metadata['post_logout_redirect_uris'] : [] as $uri) {
            if (\is_string($uri)) {
                $this->allowPostLogoutRedirect($clientId, $uri);
            }
        }

        return RoutingHttpClient::response(201, array_filter([
            'client_id' => $clientId,
            'client_secret' => $secret,
            'client_secret_expires_at' => $secret === null ? null : 0,
            'client_id_issued_at' => $this->clock->now()->getTimestamp(),
            'token_endpoint_auth_method' => $method,
        ], static fn(mixed $value): bool => $value !== null) + $metadata, ['Cache-Control' => 'no-store']);
    }

    /**
     * Plays the user entering the user code on another device and approving (RFC 8628, section 3.3).
     */
    public function approveDevice(string $userCode, ?string $subject = null): self
    {
        foreach ($this->deviceCodes as $deviceCode => $grant) {
            if ($grant['user_code'] === $userCode) {
                $this->deviceCodes[$deviceCode]['status'] = 'approved';
                $this->deviceCodes[$deviceCode]['sub'] = $subject ?? array_key_first($this->users) ?? throw new LogicException('No user registered.');

                return $this;
            }
        }

        throw new LogicException('Unknown user code.');
    }

    /**
     * Plays the user declining the device authorization.
     */
    public function denyDevice(string $userCode): self
    {
        foreach ($this->deviceCodes as $deviceCode => $grant) {
            if ($grant['user_code'] === $userCode) {
                $this->deviceCodes[$deviceCode]['status'] = 'denied';

                return $this;
            }
        }

        throw new LogicException('Unknown user code.');
    }

    /**
     * RFC 8628, section 3.1.
     */
    private function deviceAuthorization(RequestInterface $request): ResponseInterface
    {
        $parameters = self::form($request);
        $clientId = $this->authenticateClient($request, $parameters);
        if ($clientId === null) {
            return self::error(401, 'invalid_client');
        }

        $deviceCode = $this->id('device');
        $userCode = strtoupper(substr(bin2hex(random_bytes(4)), 0, 4) . '-' . substr(bin2hex(random_bytes(4)), 0, 4));
        $this->deviceCodes[$deviceCode] = [
            'client_id' => $clientId,
            'user_code' => $userCode,
            'scope' => $parameters['scope'] ?? '',
            'authorization_details' => $parameters['authorization_details'] ?? null,
            'expires' => $this->clock->now()->getTimestamp() + 600,
            'interval' => 5,
            'last_poll' => null,
            'status' => 'pending',
            'sub' => null,
        ];

        return RoutingHttpClient::response(200, [
            'device_code' => $deviceCode,
            'user_code' => $userCode,
            'verification_uri' => $this->issuer . '/device/verify',
            'verification_uri_complete' => $this->issuer . '/device/verify?user_code=' . $userCode,
            'expires_in' => 600,
            'interval' => 5,
        ], ['Cache-Control' => 'no-store']);
    }

    /**
     * RFC 8628, section 3.4 and 3.5.
     *
     * @param array<string, string> $parameters
     */
    private function pollDevice(string $clientId, array $parameters): ResponseInterface
    {
        $deviceCode = $parameters['device_code'] ?? '';
        $grant = $this->deviceCodes[$deviceCode] ?? null;
        if ($grant === null || $grant['client_id'] !== $clientId) {
            return self::error(400, 'invalid_grant');
        }
        $now = $this->clock->now()->getTimestamp();
        if ($grant['expires'] <= $now) {
            return self::error(400, 'expired_token');
        }
        if ($grant['last_poll'] !== null && $now - $grant['last_poll'] < $grant['interval']) {
            $this->deviceCodes[$deviceCode]['interval'] += 5;
            $this->deviceCodes[$deviceCode]['last_poll'] = $now;

            return self::error(400, 'slow_down');
        }
        $this->deviceCodes[$deviceCode]['last_poll'] = $now;

        return match ($grant['status']) {
            'approved' => (function () use ($deviceCode, $clientId, $grant, $now): ResponseInterface {
                unset($this->deviceCodes[$deviceCode]);

                return $this->issueTokens($clientId, (string) $grant['sub'], $grant['scope'], $now, null, $grant['authorization_details']);
            })(),
            'denied' => self::error(400, 'access_denied'),
            default => self::error(400, 'authorization_pending'),
        };
    }

    /**
     * RFC 6749, section 4.4: confidential clients only.
     *
     * @param array<string, string> $parameters
     */
    private function clientCredentials(string $clientId, array $parameters): ResponseInterface
    {
        $client = $this->clients[$clientId] ?? null;
        if ($client === null || ($client['secret'] === null && $client['keys'] === null)) {
            return self::error(400, 'unauthorized_client');
        }
        if (isset($parameters['authorization_details']) && !$this->knownAuthorizationDetails($parameters['authorization_details'])) {
            return self::error(400, 'invalid_authorization_details');
        }

        $accessToken = $this->id('at');
        $scope = $parameters['scope'] ?? '';
        $this->accessTokens[$accessToken] = ['client_id' => $clientId, 'sub' => $clientId, 'scope' => $scope, 'exp' => $this->clock->now()->getTimestamp() + 300, 'jkt' => $this->requestJkt];

        return RoutingHttpClient::response(200, array_filter([
            'access_token' => $accessToken,
            'token_type' => $this->requestJkt === null ? 'Bearer' : 'DPoP',
            'expires_in' => 300,
            'scope' => $scope === '' ? null : $scope,
            'authorization_details' => isset($parameters['authorization_details']) ? json_decode($parameters['authorization_details'], true) : null,
        ], static fn(mixed $value): bool => $value !== null), ['Cache-Control' => 'no-store']);
    }

    /**
     * RFC 8693: exchanges access tokens issued by this provider.
     *
     * @param array<string, string> $parameters
     */
    private function exchange(string $clientId, array $parameters, RequestInterface $request): ResponseInterface
    {
        $this->tokenExchanges[] = $parameters + ['audiences' => self::repeated($request, 'audience'), 'resources' => self::repeated($request, 'resource')];
        if (($parameters['subject_token_type'] ?? null) !== 'urn:ietf:params:oauth:token-type:access_token') {
            return self::error(400, 'invalid_request');
        }
        $subject = $this->accessTokens[$parameters['subject_token'] ?? ''] ?? null;
        if ($subject === null || $subject['exp'] <= $this->clock->now()->getTimestamp()) {
            return self::error(400, 'invalid_grant');
        }
        if (isset($parameters['actor_token']) && !isset($this->accessTokens[$parameters['actor_token']])) {
            return self::error(400, 'invalid_grant');
        }

        $accessToken = $this->id('at');
        $scope = $parameters['scope'] ?? $subject['scope'];
        $this->accessTokens[$accessToken] = ['client_id' => $clientId, 'sub' => $subject['sub'], 'scope' => $scope, 'exp' => $this->clock->now()->getTimestamp() + 300];

        return RoutingHttpClient::response(200, [
            'access_token' => $accessToken,
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'scope' => $scope,
        ], ['Cache-Control' => 'no-store']);
    }

    /**
     * RFC 7523, section 2.1: assertions signed with the client's registered keys, for any registered user.
     *
     * @param array<string, string> $parameters
     */
    private function jwtBearer(string $clientId, array $parameters): ResponseInterface
    {
        $keys = $this->clients[$clientId]['keys'] ?? null;
        $assertion = $parameters['assertion'] ?? '';
        try {
            if ($keys === null) {
                return self::error(400, 'invalid_grant');
            }
            $algorithm = SignatureAlgorithm::fromHeader(CompactJws::fromString($assertion)->header);
            $claims = new WebTokenJwsVerifier()->verify($assertion, $keys, [$algorithm])->claims();
        } catch (JoseException) {
            return self::error(400, 'invalid_grant');
        }

        $jti = \is_string($claims['jti'] ?? null) ? $claims['jti'] : null;
        $subject = \is_string($claims['sub'] ?? null) ? $claims['sub'] : null;
        if (
            $subject === null || !isset($this->users[$subject])
            || ($claims['aud'] ?? null) !== $this->issuer
            || !\is_int($claims['exp'] ?? null) || $claims['exp'] <= $this->clock->now()->getTimestamp()
            || $jti === null || isset($this->usedAssertionIds[$jti])
        ) {
            return self::error(400, 'invalid_grant');
        }
        $this->usedAssertionIds[$jti] = true;

        return $this->issueTokens($clientId, $subject, $parameters['scope'] ?? '', $this->clock->now()->getTimestamp(), null, $parameters['authorization_details'] ?? null);
    }

    private function knownAuthorizationDetails(string $json): bool
    {
        $details = json_decode($json, true);
        if (!\is_array($details)) {
            return false;
        }
        foreach ($details as $detail) {
            if (!\is_array($detail) || !\in_array($detail['type'] ?? null, ['payment_initiation', 'account_information'], true)) {
                return false;
            }
        }

        return true;
    }

    private function userInfo(RequestInterface $request): ResponseInterface
    {
        [$scheme, $value] = explode(' ', $request->getHeaderLine('Authorization'), 2) + ['', ''];
        $token = $this->accessTokens[$value] ?? null;
        if (!\in_array($scheme, ['Bearer', 'DPoP'], true) || $token === null || $token['exp'] <= $this->clock->now()->getTimestamp()) {
            return RoutingHttpClient::response(401, '', ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
        }
        if (($token['x5t'] ?? null) !== null && $token['x5t'] !== $this->presentedCertificate) {
            // RFC 8705, section 3: certificate-bound tokens only together with the certificate.
            return RoutingHttpClient::response(401, '', ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
        }
        if (($token['jkt'] ?? null) !== null) {
            // RFC 9449, section 7: the DPoP scheme and a proof with "ath", signed with the bound key.
            $jkt = $scheme === 'DPoP' ? $this->verifyDpopProof($request->getHeaderLine('DPoP'), 'GET', $this->issuer . '/userinfo', $value) : null;
            if ($jkt === 'use_dpop_nonce') {
                return RoutingHttpClient::response(401, '', ['WWW-Authenticate' => 'DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"', 'DPoP-Nonce' => (string) $this->dpopNonce]);
            }
            if ($jkt !== $token['jkt']) {
                return RoutingHttpClient::response(401, '', ['WWW-Authenticate' => 'DPoP error="invalid_token", algs="ES256 PS256 EdDSA RS256"']);
            }
        }

        return RoutingHttpClient::response(200, ($this->users[$token['sub']] ?? ['sub' => $token['sub']]) + ($this->userInfoClaims[$token['sub']] ?? []));
    }

    private function revoke(RequestInterface $request): ResponseInterface
    {
        $parameters = self::form($request);
        if ($this->authenticateClient($request, $parameters) === null) {
            return self::error(401, 'invalid_client');
        }
        unset($this->accessTokens[$parameters['token'] ?? ''], $this->refreshTokens[$parameters['token'] ?? '']);

        return RoutingHttpClient::response(200, '');
    }

    private function introspect(RequestInterface $request): ResponseInterface
    {
        $parameters = self::form($request);
        if ($this->authenticateClient($request, $parameters) === null) {
            return self::error(401, 'invalid_client');
        }
        $token = $this->accessTokens[$parameters['token'] ?? ''] ?? null;

        return RoutingHttpClient::response(200, $token === null ? ['active' => false] : ['active' => true, 'sub' => $token['sub'], 'client_id' => $token['client_id'], 'scope' => $token['scope'], 'exp' => $token['exp']]);
    }

    /**
     * @param array<string, string> $parameters
     */
    private function authenticateClient(RequestInterface $request, array $parameters): ?string
    {
        $authorization = $request->getHeaderLine('Authorization');
        if (str_starts_with($authorization, 'Basic ')) {
            [$id, $secret] = explode(':', (string) base64_decode(substr($authorization, 6), true), 2) + ['', ''];
            $id = urldecode($id);

            return ($this->clients[$id]['secret'] ?? null) !== null && hash_equals((string) $this->clients[$id]['secret'], urldecode($secret)) ? $id : null;
        }

        $id = $parameters['client_id'] ?? '';
        $client = $this->clients[$id] ?? null;
        if ($client === null) {
            return null;
        }

        if (isset($parameters['client_assertion'])) {
            return ($parameters['client_assertion_type'] ?? null) === 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
                && $this->verifyAssertion($parameters['client_assertion'], $id, $client) ? $id : null;
        }
        if (isset($parameters['client_secret'])) {
            return $client['secret'] !== null && hash_equals($client['secret'], $parameters['client_secret']) ? $id : null;
        }

        if (isset($this->clientCertificates[$id])) {
            return $this->presentedCertificate === $this->clientCertificates[$id] ? $id : null;
        }

        return $client['secret'] === null && $client['keys'] === null ? $id : null;
    }

    /**
     * @param array{secret: string|null, redirect_uris: list<string>, keys: JwkSet|null} $client
     */
    private function verifyAssertion(string $assertion, string $clientId, array $client): bool
    {
        try {
            $algorithm = SignatureAlgorithm::fromHeader(CompactJws::fromString($assertion)->header);
            $keys = $algorithm->isSymmetric()
                ? ($client['secret'] === null ? null : new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($client['secret'])])))
                : $client['keys'];
            if ($keys === null) {
                return false;
            }
            $claims = new WebTokenJwsVerifier()->verify($assertion, $keys, [$algorithm])->claims();
        } catch (JoseException) {
            return false;
        }

        $jti = \is_string($claims['jti'] ?? null) ? $claims['jti'] : null;
        $valid = ($claims['iss'] ?? null) === $clientId
            && ($claims['sub'] ?? null) === $clientId
            && \in_array($claims['aud'] ?? null, [$this->issuer, $this->issuer . '/token'], true)
            && \is_int($claims['exp'] ?? null) && $claims['exp'] > $this->clock->now()->getTimestamp()
            && $jti !== null && !isset($this->usedAssertionIds[$jti]);
        if ($valid) {
            $this->usedAssertionIds[(string) $jti] = true;
        }

        return $valid;
    }

    /**
     * Validates a DPoP proof (RFC 9449, section 4.3) and returns the thumbprint of its key, "use_dpop_nonce" if the
     * nonce is missing or stale, or null if the proof is invalid.
     */
    private function verifyDpopProof(string $proof, string $method, string $uri, ?string $accessToken): ?string
    {
        try {
            $header = CompactJws::fromString($proof)->header;
            $jwk = $header['jwk'] ?? null;
            if (($header['typ'] ?? null) !== 'dpop+jwt' || !\is_array($jwk)) {
                return null;
            }
            /** @var array<string, mixed> $jwk */
            $key = Jwk::fromArray($jwk);
            $algorithm = SignatureAlgorithm::fromHeader($header);
            if ($algorithm->isSymmetric() || $key->isPrivate()) {
                return null;
            }
            $claims = new WebTokenJwsVerifier()->verify($proof, new JwkSet($key), [$algorithm])->claims();
        } catch (JoseException) {
            return null;
        }
        $this->dpopProofs[] = $claims;

        $now = $this->clock->now()->getTimestamp();
        $jti = $claims['jti'] ?? null;
        $valid = ($claims['htm'] ?? null) === $method
            && ($claims['htu'] ?? null) === $uri
            && \is_int($claims['iat'] ?? null) && abs($claims['iat'] - $now) <= 60
            && \is_string($jti) && !isset($this->usedProofIds[$jti])
            && ($accessToken === null || ($claims['ath'] ?? null) === Base64Url::encode(hash('sha256', $accessToken, true)));
        if (!$valid) {
            return null;
        }
        if ($this->dpopNonce !== null && ($claims['nonce'] ?? null) !== $this->dpopNonce) {
            return 'use_dpop_nonce';
        }
        $this->usedProofIds[$jti] = true;

        return $key->thumbprint();
    }

    /**
     * @param array<string, string> $parameters
     */
    private function callback(string $redirectUri, array $parameters): string
    {
        return $redirectUri . (str_contains($redirectUri, '?') ? '&' : '?') . http_build_query($parameters);
    }

    private function id(string $prefix): string
    {
        return $prefix . '-' . ++$this->counter . '-' . bin2hex(random_bytes(8));
    }

    /**
     * @return array<string, string>
     */
    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        return self::strings($query);
    }

    /**
     * @return array<string, string>
     */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $parameters);

        return self::strings($parameters);
    }

    /**
     * @param array<array-key, mixed> $values
     *
     * @return array<string, string>
     */
    private static function strings(array $values): array
    {
        $strings = [];
        foreach ($values as $key => $value) {
            if (\is_string($key) && \is_string($value)) {
                $strings[$key] = $value;
            }
        }

        return $strings;
    }

    /**
     * All values of a parameter that may occur several times in a form body.
     *
     * @return list<string>
     */
    private static function repeated(RequestInterface $request, string $name): array
    {
        $values = [];
        foreach (explode('&', (string) $request->getBody()) as $pair) {
            [$key, $value] = explode('=', $pair, 2) + ['', ''];
            if (urldecode($key) === $name) {
                $values[] = urldecode($value);
            }
        }

        return $values;
    }

    private static function error(int $status, string $error): ResponseInterface
    {
        return RoutingHttpClient::response($status, ['error' => $error]);
    }
}
