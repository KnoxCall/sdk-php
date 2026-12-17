<?php

declare(strict_types=1);

namespace KnoxCall\Transport;

use KnoxCall\ApiException;

/**
 * The SDK never follows a redirect (PARITY §4 and §5; wave-3 row 3-1020).
 *
 * WHY. The Node and Go SDKs followed a relayed 3xx by default and re-sent
 * `x-knoxcall-key` and `X-Knox-Upstream-Authorization` (and, on a 307/308,
 * the body) to the host the `Location` named: both libraries drop
 * `Authorization` across origins and copy every other header. The data plane
 * relays an upstream's 3xx with its `Location`, and a tenant chooses the
 * upstream. curl never follows unless CURLOPT_FOLLOWLOCATION is set, and
 * {@see CurlTransport} now sets it to false explicitly; a caller-supplied
 * {@see TransportInterface} must not follow either (its contract says so).
 *
 * THE RULE, identical in all five SDKs:
 *   - nothing is ever sent to a `Location`, same-origin included;
 *   - `call()` / `ephemeral()` return the 3xx raw (the upstream's status
 *     belongs to the caller, PARITY §5);
 *   - every other request that carries a credential (management, the token
 *     endpoint, the credentials-file refresh, `exchangeToken`, the CLI)
 *     throws `redirect_refused` naming the target ORIGIN. The full
 *     `Location` is never echoed: it can carry a presigned signature.
 *
 * Guard: tests/RedirectsTest.php drives the real client and the real curl
 * transport over two real local origins from sdk/fixtures/redirect-policy.json.
 */
final class Redirects
{
    /** The machine code on every refused redirect, in all five SDKs. */
    public const REFUSED = 'redirect_refused';

    /** A redirect: any 3xx except 304 Not Modified, which is not a redirect. */
    public static function isRedirect(int $status): bool
    {
        return $status >= 300 && $status < 400 && $status !== 304;
    }

    /** `scheme://host[:port]` of where a `Location` points, resolved against the request URL. */
    public static function targetOrigin(string $requestUrl, ?string $location): string
    {
        if ($location === null || $location === '') {
            return '(no Location header)';
        }
        $loc = parse_url($location);
        if ($loc === false) {
            return '(an unparseable Location)';
        }
        if (isset($loc['host'])) {
            // Absolute, or scheme-relative (`//host/path`): the scheme is the request's when absent.
            $scheme = $loc['scheme'] ?? (parse_url($requestUrl, PHP_URL_SCHEME) ?: 'https');
            return self::format((string) $scheme, $loc['host'], $loc['port'] ?? null);
        }
        // Relative: same origin as the request.
        return self::originOf($requestUrl);
    }

    /** The one message, so all five SDKs say the same thing. */
    public static function message(int $status, string $requestUrl, ?string $location): string
    {
        return sprintf(
            'refused to follow a %d redirect from %s to %s: KnoxCall SDKs never follow redirects, '
            . 'so no credential is re-sent (PARITY §4). Check the base URL.',
            $status,
            self::originOf($requestUrl),
            self::targetOrigin($requestUrl, $location),
        );
    }

    /**
     * Throw the base API error when a credential-bearing, non-data-plane
     * request was answered with a redirect; return otherwise.
     *
     * @param array{status: int, headers: array<string, string>, body: string} $response
     * @throws ApiException
     */
    public static function refuse(string $requestUrl, array $response): void
    {
        if (!self::isRedirect($response['status'])) {
            return;
        }
        throw new ApiException(
            self::message($response['status'], $requestUrl, $response['headers']['location'] ?? null),
            $response['status'],
            self::REFUSED,
            $response['headers']['x-request-id'] ?? null,
            $response['headers'],
            $response['body'],
        );
    }

    private static function originOf(string $url): string
    {
        $u = parse_url($url);
        if ($u === false || !isset($u['host'])) {
            return $url;
        }
        return self::format((string) ($u['scheme'] ?? 'https'), $u['host'], $u['port'] ?? null);
    }

    private static function format(string $scheme, string $host, ?int $port): string
    {
        return $scheme . '://' . $host . ($port !== null ? ':' . $port : '');
    }
}
