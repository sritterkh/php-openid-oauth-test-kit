<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\OAuthClient;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeRequest;
use Sritterkh\OAuth\Grant\TokenExchange\TokenType;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OAuthTestKit\TestEnvironment;

/**
 * The grants beyond the authorization code (client credentials, device, token exchange, JWT bearer) against the
 * in-process provider, over the complete client stack.
 */
#[CoversClass(FakeOpenIdProvider::class)]
final class GrantsEndToEndTest extends TestCase
{
    private const SECRET = 'a-client-secret-with-at-least-32-bytes!';

    private FakeOpenIdProvider $provider;
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->provider = new FakeOpenIdProvider()
            ->registerClient('service', self::SECRET)
            ->registerClient('tv', null)
            ->addUser('alice', ['email' => 'alice@example.org']);
        $this->test = new TestEnvironment($this->provider, $this->provider->clock);
    }

    #[Test]
    public function clientCredentialsWithAuthorizationDetails(): void
    {
        $tokens = $this->client('service')->clientCredentials()->request(['reports'], AuthorizationDetails::of(['type' => 'account_information', 'actions' => ['read']]));

        self::assertSame(['reports'], $tokens->scopes);
        self::assertSame([['type' => 'account_information', 'actions' => ['read']]], $tokens->authorizationDetails()?->details);
        self::assertNull($tokens->refreshToken);

        $this->expectException(ProviderIncompatibleException::class);
        $this->client('service')->clientCredentials()->request([], AuthorizationDetails::of(['type' => 'unknown']));
    }

    #[Test]
    public function deviceAuthorizationForPublicClients(): void
    {
        $flow = $this->client('tv')->deviceAuthorization();
        $authorization = $flow->start(['openid', 'profile']);
        self::assertStringStartsWith('https://op.test/device/verify', $authorization->verificationUri);

        $polls = 0;
        $tokens = $flow->await($authorization, function (int $seconds): void {
            $this->provider->clock->advance(\sprintf('+%d seconds', $seconds));
        }, function () use (&$polls, $authorization): void {
            if (++$polls === 2) {
                $this->provider->approveDevice($authorization->userCode, 'alice');
            }
        });

        self::assertSame(2, $polls);
        self::assertIsString($tokens->parameter('id_token'));
    }

    #[Test]
    public function pollingTooFastSlowsDownAndDenialsAndExpiryEndTheFlow(): void
    {
        $flow = $this->client('tv')->deviceAuthorization();
        $authorization = $flow->start();

        self::assertFalse($flow->poll($authorization)->isCompleted());
        $result = $flow->poll($authorization);
        self::assertSame(10, $result->authorization->interval, 'polled without waiting: slow_down');

        $this->provider->denyDevice($authorization->userCode);
        $this->provider->clock->advance('+10 seconds');
        try {
            $flow->poll($result->authorization);
            self::fail('A denied authorization must raise an exception.');
        } catch (AccessDeniedException) {
            self::addToAssertionCount(1);
        }

        $expired = $flow->start();
        $this->provider->clock->advance('+601 seconds');
        $this->expectException(TransactionException::class);
        $flow->poll($expired);
    }

    #[Test]
    public function tokenExchangeWithSeveralAudiences(): void
    {
        $client = $this->client('service');
        $subject = $client->clientCredentials()->request(['orders']);

        $result = $client->tokenExchange()->exchange(TokenExchangeRequest::forSubject($subject->accessToken)->withAudience('orders', 'billing')->withScopes('orders:read'));

        self::assertSame(TokenType::ACCESS_TOKEN, $result->issuedTokenType);
        self::assertNotSame($subject->accessToken, $result->token());
        self::assertSame(['orders', 'billing'], $this->provider->tokenExchanges[0]['audiences']);

        $this->expectException(InvalidGrantException::class);
        $client->tokenExchange()->exchange(TokenExchangeRequest::forSubject('unknown-token'));
    }

    #[Test]
    public function jwtBearerAssertionsSignedWithRegisteredKeys(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'svc-1');
        $this->provider->registerClient('trusted', self::SECRET, [], new JwkSet($key->toPublic()));
        $grant = $this->client('trusted')->jwtBearer();

        $assertion = $grant->createAssertion(KeyReference::inline((string) json_encode($key->toArray())), SignatureAlgorithm::ES256, 'trusted', 'alice');
        $tokens = $grant->request($assertion, ['openid', 'email']);
        self::assertIsString($tokens->parameter('id_token'));

        $this->expectException(InvalidGrantException::class);
        $grant->request($assertion, ['openid'], null);
    }

    private function client(string $clientId): OAuthClient
    {
        $configuration = ClientConfiguration::builder($clientId)
            ->issuer('https://op.test')
            ->clientId($clientId)
            ->clientAuthentication($clientId === 'tv' ? new NoClientAuthentication() : new ClientSecretBasic(SecretReference::plain(self::SECRET)))
            ->build();

        return OAuthClient::create($configuration, $this->test->environment);
    }
}
