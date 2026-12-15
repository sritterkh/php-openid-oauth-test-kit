<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Http;

use Closure;
use LogicException;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * PSR-18 client answering by method and URL (without query), recording all requests.
 */
final class RoutingHttpClient implements ClientInterface
{
    /** @var list<RequestInterface> */
    public array $requests = [];

    /** @var array<string, Closure(RequestInterface): ResponseInterface> */
    private array $routes = [];

    /**
     * @param Closure(RequestInterface): ResponseInterface $handler
     */
    public function on(string $method, string $url, Closure $handler): self
    {
        $this->routes[strtoupper($method) . ' ' . $url] = $handler;

        return $this;
    }

    /**
     * @param array<array-key, mixed>|string $body array bodies are JSON-encoded
     * @param array<string, string>          $headers
     */
    public function respond(string $method, string $url, int $status, array|string $body = [], array $headers = []): self
    {
        return $this->on($method, $url, static fn(): ResponseInterface => self::response($status, $body, $headers));
    }

    /**
     * @param array<array-key, mixed>|string $body
     * @param array<string, string>          $headers
     */
    public static function response(int $status, array|string $body = [], array $headers = []): ResponseInterface
    {
        $isJson = \is_array($body);

        return new Response(
            $status,
            $headers + ($isJson ? ['Content-Type' => 'application/json'] : []),
            $isJson ? (string) json_encode($body, \JSON_UNESCAPED_SLASHES) : $body,
        );
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $uri = $request->getUri()->withQuery('')->withFragment('');
        $handler = $this->routes[strtoupper($request->getMethod()) . ' ' . $uri] ?? throw new LogicException(\sprintf('No route for %s %s', $request->getMethod(), $uri));

        return $handler($request);
    }

    /**
     * @return list<RequestInterface>
     */
    public function requestsTo(string $url): array
    {
        return array_values(array_filter($this->requests, static fn(RequestInterface $request): bool => (string) $request->getUri()->withQuery('') === $url));
    }
}
