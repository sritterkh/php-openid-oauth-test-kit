<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Http;

use Psr\Http\Client\NetworkExceptionInterface;
use Psr\Http\Message\RequestInterface;
use RuntimeException;

final class NetworkException extends RuntimeException implements NetworkExceptionInterface
{
    public function __construct(private readonly RequestInterface $request)
    {
        parent::__construct('Connection refused');
    }

    public function getRequest(): RequestInterface
    {
        return $this->request;
    }
}
