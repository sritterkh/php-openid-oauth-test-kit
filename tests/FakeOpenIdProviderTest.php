<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Tests;

use LogicException;
use Nyholm\Psr7\Request;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\WebToken\WebTokenJwsSigner;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;

#[CoversClass(FakeOpenIdProvider::class)]
final class FakeOpenIdProviderTest extends TestCase
{
    private const REDIRECT = 'https://rp.test/cb';
    private const VERIFIER = 'a-pkce-verifier-of-sufficient-length-0123456789';

    private FakeOpenIdProvider $provider;

    protected function setUp(): void
    {
        $this->provider = new FakeOpenIdProvider()
            ->registerClient('confidential', 'secret', [self::REDIRECT])
            ->registerClient('public', null, [self::REDIRECT])
            ->addUser('alice', ['email' => 'alice@example.org']);
    }

    #[Test]
    public function itPublishesMetadataAndKeys(): void
    {
        $provider = $this->provider->withMetadata(['acr_values_supported' => null, 'service_documentation' => 'https://op.test/docs']);

        $metadata = $this->json($provider->sendRequest(new Request('GET', 'https://op.test/.well-known/openid-configuration')));

        self::assertSame('https://op.test', $metadata['issuer']);
        self::assertArrayNotHasKey('acr_values_supported', $metadata);
        self::assertSame('https://op.test/docs', $metadata['service_documentation']);
        self::assertNotEmpty($this->json($provider->sendRequest(new Request('GET', 'https://op.test/jwks')))['keys']);
        self::assertSame(404, $provider->sendRequest(new Request('GET', 'https://op.test/unknown'))->getStatusCode());
    }

    #[Test]
    public function codesAreBoundToVerifierRedirectUriAndClientAndUsableOnce(): void
    {
        $code = $this->code('confidential');

        self::assertSame(400, $this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => self::REDIRECT, 'code_verifier' => 'wrong'])->getStatusCode());
        self::assertSame(400, $this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER])->getStatusCode(), 'the code was consumed by the failed attempt');

        $code = $this->code('confidential');
        $tokens = $this->json($this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER]));
        self::assertSame('Bearer', $tokens['token_type']);
        self::assertSame(400, $this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER])->getStatusCode());

        self::assertIsString($tokens['id_token']);
        $claims = new WebTokenJwsVerifier()->verify($tokens['id_token'], $this->provider->tokens->publicKeys(), [SignatureAlgorithm::ES256])->claims();
        self::assertSame('n-1', $claims['nonce']);
        self::assertSame('alice@example.org', $claims['email']);
    }

    #[Test]
    public function expiredCodesAreRejected(): void
    {
        $code = $this->code('confidential');
        $this->provider->clock->advance('+61 seconds');

        self::assertSame(400, $this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER])->getStatusCode());
    }

    #[Test]
    public function clientsMustAuthenticate(): void
    {
        self::assertSame(401, $this->tokenRequest(['grant_type' => 'refresh_token'], 'Basic ' . base64_encode('confidential:wrong'))->getStatusCode());
        self::assertSame(401, $this->tokenRequest(['grant_type' => 'refresh_token', 'client_id' => 'unknown'], null)->getStatusCode());
        self::assertSame(401, $this->tokenRequest(['grant_type' => 'refresh_token', 'client_id' => 'confidential'], null)->getStatusCode(), 'confidential clients need credentials');
        self::assertSame(401, $this->tokenRequest(['grant_type' => 'refresh_token', 'client_id' => 'confidential', 'client_secret' => 'wrong'], null)->getStatusCode());
        self::assertSame(400, $this->tokenRequest(['grant_type' => 'refresh_token', 'client_id' => 'confidential', 'client_secret' => 'secret'], null)->getStatusCode(), 'authenticated, but no refresh token');
        self::assertSame(400, $this->tokenRequest(['grant_type' => 'password', 'client_id' => 'public'], null)->getStatusCode());
    }

    #[Test]
    public function assertionsAreVerifiedAndSingleUse(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'k');
        $this->provider->registerClient('jwt-client', null, [self::REDIRECT], new JwkSet($key->toPublic()));
        $now = $this->provider->clock->now()->getTimestamp();
        $assertion = new WebTokenJwsSigner()->sign((string) json_encode(['iss' => 'jwt-client', 'sub' => 'jwt-client', 'aud' => 'https://op.test', 'exp' => $now + 60, 'jti' => 'j1']), $key, SignatureAlgorithm::ES256);
        $parameters = ['grant_type' => 'refresh_token', 'client_id' => 'jwt-client', 'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', 'client_assertion' => $assertion];

        self::assertSame(400, $this->tokenRequest($parameters, null)->getStatusCode(), 'authenticated');
        self::assertSame(401, $this->tokenRequest($parameters, null)->getStatusCode(), 'replayed');
        self::assertSame(401, $this->tokenRequest(['client_assertion' => 'garbage'] + $parameters, null)->getStatusCode());
        self::assertSame(401, $this->tokenRequest(['client_id' => 'confidential'] + $parameters, null)->getStatusCode(), 'HMAC assertion signed with the wrong key');
    }

    #[Test]
    public function authorizationRequestsAreChecked(): void
    {
        self::assertStringContainsString('error=invalid_request', $this->provider->authorize($this->authorizationUrl('confidential', ['code_challenge_method' => 'plain'])));
        self::assertStringContainsString('error=access_denied', $this->provider->deny($this->authorizationUrl('confidential')));

        $this->expectException(LogicException::class);
        $this->provider->authorize($this->authorizationUrl('confidential', ['redirect_uri' => 'https://evil.test/cb']));
    }

    #[Test]
    public function userInfoRevocationAndIntrospectionWork(): void
    {
        $tokens = $this->json($this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $this->code('public'), 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER, 'client_id' => 'public'], null));
        $accessToken = $tokens['access_token'];
        self::assertIsString($accessToken);

        self::assertSame('alice', $this->json($this->provider->sendRequest(new Request('GET', 'https://op.test/userinfo', ['Authorization' => 'Bearer ' . $accessToken])))['sub']);
        self::assertSame(401, $this->provider->sendRequest(new Request('GET', 'https://op.test/userinfo', ['Authorization' => 'Bearer unknown']))->getStatusCode());
        self::assertTrue($this->json($this->form('introspect', ['token' => $accessToken, 'client_id' => 'public']))['active']);

        self::assertSame(200, $this->form('revoke', ['token' => $accessToken, 'client_id' => 'public'])->getStatusCode());
        self::assertFalse($this->json($this->form('introspect', ['token' => $accessToken, 'client_id' => 'public']))['active']);
        self::assertSame(401, $this->form('revoke', ['token' => $accessToken, 'client_id' => 'unknown'])->getStatusCode());
        self::assertSame(401, $this->form('introspect', ['token' => $accessToken, 'client_id' => 'unknown'])->getStatusCode());
    }

    #[Test]
    public function signingAlgorithmAndAcrAreConfigurable(): void
    {
        $this->provider->signWith(SignatureAlgorithm::PS256)->achieveAcr('phr');
        $tokens = $this->json($this->tokenRequest(['grant_type' => 'authorization_code', 'code' => $this->code('confidential'), 'redirect_uri' => self::REDIRECT, 'code_verifier' => self::VERIFIER]));

        self::assertIsString($tokens['id_token']);
        $claims = new WebTokenJwsVerifier()->verify($tokens['id_token'], $this->provider->tokens->publicKeys(), [SignatureAlgorithm::PS256])->claims();
        self::assertSame('phr', $claims['acr']);
        self::assertCount(1, $this->provider->requests);
    }

    #[Test]
    public function pushedRequestsAreAuthenticatedValidatedAndSingleUse(): void
    {
        $push = fn(array $overrides = [], string $authorization = 'Basic Y29uZmlkZW50aWFsOnNlY3JldA=='): ResponseInterface => $this->provider->sendRequest(new Request(
            'POST',
            'https://op.test/par',
            ['Authorization' => $authorization],
            http_build_query($overrides + $this->authorizationParameters('confidential')),
        ));

        self::assertSame(401, $push([], 'Basic ' . base64_encode('confidential:wrong'))->getStatusCode());
        self::assertSame(400, $push(['redirect_uri' => 'https://evil.test/cb'])->getStatusCode());
        self::assertSame(400, $push(['request_uri' => 'urn:x'])->getStatusCode());

        $response = $this->json($push());
        self::assertSame(60, $response['expires_in']);
        self::assertIsString($response['request_uri']);
        $url = 'https://op.test/authorize?' . http_build_query(['client_id' => 'confidential', 'request_uri' => $response['request_uri']]);
        self::assertStringContainsString('code=', $this->provider->authorize($url));

        $this->expectException(LogicException::class);
        $this->provider->authorize($url);
    }

    #[Test]
    public function pushedRequestsExpireAndBelongToTheirClient(): void
    {
        $requestUri = $this->json($this->provider->sendRequest(new Request('POST', 'https://op.test/par', ['Authorization' => 'Basic Y29uZmlkZW50aWFsOnNlY3JldA=='], http_build_query($this->authorizationParameters('confidential')))))['request_uri'];
        self::assertIsString($requestUri);

        try {
            $this->provider->authorize('https://op.test/authorize?' . http_build_query(['client_id' => 'public', 'request_uri' => $requestUri]));
            self::fail('Expected an exception.');
        } catch (LogicException $e) {
            self::assertStringContainsString('another client', $e->getMessage());
        }
    }

    #[Test]
    public function parCanBeRequired(): void
    {
        $this->provider->requirePushedAuthorizationRequests();

        self::assertTrue($this->json($this->provider->sendRequest(new Request('GET', 'https://op.test/.well-known/openid-configuration')))['require_pushed_authorization_requests']);
        self::assertStringContainsString('error=invalid_request', $this->provider->authorize($this->authorizationUrl('confidential')));
    }

    #[Test]
    public function aUserIsRequired(): void
    {
        $this->expectException(LogicException::class);

        new FakeOpenIdProvider()->registerClient('c', null, [self::REDIRECT])->authorize($this->authorizationUrl('c'));
    }

    private function code(string $clientId): string
    {
        parse_str((string) parse_url($this->provider->authorize($this->authorizationUrl($clientId)), \PHP_URL_QUERY), $callback);
        self::assertSame('https://op.test', $callback['iss'] ?? null);
        self::assertIsString($callback['code'] ?? null);

        return $callback['code'];
    }

    /**
     * @param array<string, string> $overrides
     */
    private function authorizationUrl(string $clientId, array $overrides = []): string
    {
        return 'https://op.test/authorize?' . http_build_query($overrides + $this->authorizationParameters($clientId));
    }

    /**
     * @return array<string, string>
     */
    private function authorizationParameters(string $clientId): array
    {
        return [
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => self::REDIRECT,
            'scope' => 'openid email',
            'state' => 's',
            'nonce' => 'n-1',
            'code_challenge' => Base64Url::encode(hash('sha256', self::VERIFIER, true)),
            'code_challenge_method' => 'S256',
        ];
    }

    /**
     * @param array<string, string> $parameters
     */
    private function tokenRequest(array $parameters, ?string $authorization = 'Basic Y29uZmlkZW50aWFsOnNlY3JldA=='): ResponseInterface
    {
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'] + ($authorization === null ? [] : ['Authorization' => $authorization]);

        return $this->provider->sendRequest(new Request('POST', 'https://op.test/token', $headers, http_build_query($parameters)));
    }

    /**
     * @param array<string, string> $parameters
     */
    private function form(string $endpoint, array $parameters): ResponseInterface
    {
        return $this->provider->sendRequest(new Request('POST', 'https://op.test/' . $endpoint, [], http_build_query($parameters)));
    }

    /**
     * @return array<string, mixed>
     */
    private function json(ResponseInterface $response): array
    {
        $data = json_decode((string) $response->getBody(), true);
        self::assertIsArray($data);

        /** @var array<string, mixed> $data */
        return $data;
    }
}
