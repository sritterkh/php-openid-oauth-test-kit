<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit;

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Client\ClientInterface;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\OAuth\Credential\DefaultKeyProvider;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuthTestKit\Cache\ArrayCache;
use Sritterkh\OAuthTestKit\Clock\FrozenClock;
use Sritterkh\OAuthTestKit\Http\MockHttpClient;

/**
 * An {@see Environment} built from test doubles, which remain accessible for assertions.
 */
final class TestEnvironment
{
    public readonly MockHttpClient $http;
    public readonly ArrayCache $cache;
    public readonly FrozenClock $clock;
    public readonly Environment $environment;

    /**
     * @param ClientInterface|null $httpClient another PSR-18 client, e.g. a {@see Provider\FakeOpenIdProvider}
     */
    public function __construct(?ClientInterface $httpClient = null, ?FrozenClock $clock = null)
    {
        $this->http = new MockHttpClient();
        $this->cache = new ArrayCache();
        $this->clock = $clock ?? new FrozenClock();
        $factory = new Psr17Factory();
        $this->environment = new Environment(
            $httpClient ?? $this->http,
            $factory,
            $factory,
            $this->cache,
            new WebTokenJoseProvider(),
            $this->clock,
            new DefaultKeyProvider(),
        );
    }
}
