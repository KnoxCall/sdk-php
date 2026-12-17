<?php

declare(strict_types=1);

namespace KnoxCall\Transport;

use KnoxCall\ConnectionException;

/**
 * Minimal HTTP transport abstraction. The default is CurlTransport; tests
 * inject a mock via the client's `transport` option.
 */
interface TransportInterface
{
    /**
     * Send one HTTP request and return the raw response. Never throws on an
     * HTTP error status — only on transport-level failure.
     *
     * MUST NOT follow a redirect: a 3xx is returned as the response (PARITY
     * §4/§5, row 3-1020). A transport that follows re-sends the request's
     * headers — the KnoxCall credential included — to the Location's host.
     * Every KnoxCall SDK holds this rule; an implementation built on Guzzle
     * must pass `'allow_redirects' => false`.
     *
     * @param array<string, string> $headers request headers (name => value)
     * @return array{status: int, headers: array<string, string>, body: string}
     *         response headers are lowercased
     *
     * @throws ConnectionException on transport failure (DNS, connect, TLS, reset)
     */
    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutMs): array;
}
