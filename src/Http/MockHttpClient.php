<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Http;

use Closure;
use LogicException;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Throwable;

/**
 * PSR-18 client that returns queued responses and records all requests.
 */
final class MockHttpClient implements ClientInterface
{
    /** @var list<RequestInterface> */
    public array $requests = [];

    /** @var list<ResponseInterface|Throwable|Closure(RequestInterface): ResponseInterface> */
    private array $queue = [];

    /**
     * @param array<array-key, mixed>|string $body array bodies are JSON-encoded
     * @param array<string, string>          $headers
     */
    public function queueResponse(int $status, array|string $body = [], array $headers = []): self
    {
        $isJson = \is_array($body);
        $this->queue[] = new Response(
            $status,
            $headers + ($isJson ? ['Content-Type' => 'application/json'] : []),
            $isJson ? (string) json_encode($body, \JSON_UNESCAPED_SLASHES) : $body,
        );

        return $this;
    }

    /**
     * @param Closure(RequestInterface): ResponseInterface $handler
     */
    public function queueHandler(Closure $handler): self
    {
        $this->queue[] = $handler;

        return $this;
    }

    public function queueException(Throwable $exception): self
    {
        $this->queue[] = $exception;

        return $this;
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $next = array_shift($this->queue) ?? throw new LogicException(\sprintf('Unexpected request: %s %s', $request->getMethod(), $request->getUri()));

        if ($next instanceof Throwable) {
            throw $next;
        }

        return $next instanceof Closure ? $next($request) : $next;
    }

    public function lastRequest(): RequestInterface
    {
        return $this->requests[\count($this->requests) - 1] ?? throw new LogicException('No request was sent.');
    }

    /**
     * @return array<string, string>
     */
    public function lastFormParameters(): array
    {
        parse_str((string) $this->lastRequest()->getBody(), $parameters);

        /** @var array<string, string> $parameters */
        return $parameters;
    }

    public function hasPendingResponses(): bool
    {
        return $this->queue !== [];
    }
}
