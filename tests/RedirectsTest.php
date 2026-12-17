<?php

declare(strict_types=1);

namespace KnoxCall\Tests;

use KnoxCall\ApiException;
use KnoxCall\Auth\CredentialsFile;
use KnoxCall\Auth\StoredCredentials;
use KnoxCall\Cli\CliError;
use KnoxCall\Cli\Common;
use KnoxCall\KnoxCall;
use KnoxCall\SignupException;
use KnoxCall\TokenExchangeException;
use KnoxCall\Transport\CurlTransport;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The no-redirect rule (PARITY §4 and §5, wave-3 row 3-1020), driven by the
 * CROSS-LANGUAGE fixture sdk/fixtures/redirect-policy.json over two REAL local
 * origins (two `php -S` servers on 127.0.0.1, router
 * tests/redirect-origin-router.php; a second port is a second origin) and the
 * REAL CurlTransport. The MockTransport every other test uses returns a 3xx
 * raw by construction, so it cannot show a redirect being followed.
 *
 * Before the fix the Node and Go SDKs followed, and the target received
 * x-knoxcall-key, X-Knox-Upstream-Authorization and the 307/308 body. curl
 * follows only with CURLOPT_FOLLOWLOCATION, which CurlTransport now sets to
 * false explicitly; the management and token paths now refuse a 3xx instead of
 * reading its body as an answer.
 */
final class RedirectsTest extends TestCase
{
    private static string $dir = '';
    /** @var array{proc: resource, url: string, log: string}|null */
    private static ?array $knox = null;
    /** @var array{proc: resource, url: string, log: string}|null */
    private static ?array $target = null;

    /** @return array<string, mixed> */
    private static function fixture(): array
    {
        $path = __DIR__ . '/../../fixtures/redirect-policy.json';
        return json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function cases(): array
    {
        $out = [];
        foreach (self::fixture()['cases'] as $case) {
            $out[$case['name']] = [$case];
        }
        return $out;
    }

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/kc-redirects-' . bin2hex(random_bytes(6));
        mkdir(self::$dir, 0700, true);
        file_put_contents(self::$dir . '/config.json', '{}');
        self::$target = self::start('target');
        self::$knox = self::start('knox');
    }

    public static function tearDownAfterClass(): void
    {
        foreach ([self::$knox, self::$target] as $server) {
            if ($server !== null) {
                proc_terminate($server['proc']);
                proc_close($server['proc']);
            }
        }
        // scandir, not glob('*'): the credentials-file test can leave a
        // dot-prefixed temp file, which glob('*') does not list.
        // best-effort: a leftover file in a per-run temp dir is harmless, and
        // a cleanup warning must not fail the suite (failOnWarning).
        foreach (array_diff(scandir(self::$dir) ?: [], ['.', '..']) as $entry) {
            @unlink(self::$dir . DIRECTORY_SEPARATOR . $entry);
        }
        if (is_dir(self::$dir)) {
            @rmdir(self::$dir);
        }
    }

    /** @return array{proc: resource, url: string, log: string} */
    private static function start(string $role): array
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($probe === false) {
            throw new \RuntimeException("no free port: {$errstr}");
        }
        $name = (string) stream_socket_get_name($probe, false);
        fclose($probe);
        $port = (int) substr($name, (int) strrpos($name, ':') + 1);

        $log = self::$dir . "/{$role}.log";
        file_put_contents($log, '');
        $env = ['KC_ROLE' => $role, 'KC_LOG' => $log, 'KC_CONFIG' => self::$dir . '/config.json'] + getenv();
        $proc = proc_open(
            [PHP_BINARY, '-S', "127.0.0.1:{$port}", __DIR__ . '/redirect-origin-router.php'],
            [0 => ['pipe', 'r'], 1 => ['file', self::$dir . "/{$role}.out", 'w'], 2 => ['file', self::$dir . "/{$role}.err", 'w']],
            $pipes,
            null,
            $env,
        );
        if (!is_resource($proc)) {
            throw new \RuntimeException("could not start php -S for {$role}");
        }
        $deadline = microtime(true) + 10.0;
        while (microtime(true) < $deadline) {
            $socket = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
            if ($socket !== false) {
                fclose($socket);
                return ['proc' => $proc, 'url' => "http://127.0.0.1:{$port}", 'log' => $log];
            }
            usleep(50_000);
        }
        throw new \RuntimeException("php -S for {$role} did not accept connections within 10s");
    }

    /** @return list<array{path: string, headers: array<string, string>, body: string, target: bool}> */
    private static function seen(string $log): array
    {
        $out = [];
        foreach (file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $out[] = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        }
        return $out;
    }

    private static function underTestPrefix(string $surface): string
    {
        return match ($surface) {
            'token' => '/oauth/token',
            'management' => '/v1/account',
            'ephemeral' => '/v1/proxy',
            default => '/report/42',
        };
    }

    /**
     * @param array<string, mixed> $case
     * @param array<string, string> $creds
     */
    private static function client(array $case, array $creds, string $base): KnoxCall
    {
        $opts = [
            'tenant' => 'acme',
            'base_url' => $base,
            'proxy_base_url' => $base,
            'retry_base_delay_ms' => 1,
            'retry_max_delay_ms' => 2,
        ];
        return new KnoxCall($opts + match ($case['credential']) {
            'legacy_key' => ['api_key' => $creds['legacy_key']],
            'oauth_token' => ['access_token' => $creds['oauth_token']],
            default => ['client_id' => $creds['client_id'], 'client_secret' => $creds['client_secret']],
        });
    }

    /**
     * @param array<string, mixed> $case
     * @param array<string, string> $creds
     */
    private static function drive(KnoxCall $client, array $case, array $creds): mixed
    {
        return match ($case['surface']) {
            'call' => $client->call('exports', [
                'path' => '/report/42',
                'method' => $case['method'],
                'body' => $case['method'] === 'GET' ? null : ['a' => 1],
            ]),
            'ephemeral' => $client->ephemeral('https://api.provider.example/v1/x', [
                'method' => $case['method'],
                'body' => ['a' => 1],
                'upstream_authorization' => $creds['upstream_authorization'],
            ]),
            // management, and token (the mint runs first, for the management GET)
            default => $client->request('GET', '/v1/account'),
        };
    }

    public function testFixtureCoversBothOutcomesAndBothTargets(): void
    {
        $outcomes = [];
        $targets = [];
        foreach (self::fixture()['cases'] as $case) {
            $outcomes[$case['expect']['outcome']] = true;
            $targets[$case['target']] = true;
        }
        ksort($outcomes);
        ksort($targets);
        self::assertSame(['raw_3xx' => true, 'redirect_refused' => true], $outcomes);
        self::assertSame(['cross_origin' => true, 'same_origin' => true], $targets);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('cases')]
    public function testRedirectPolicy(array $case): void
    {
        $creds = self::fixture()['credentials'];
        $cross = $case['target'] === 'cross_origin';
        file_put_contents(self::$dir . '/config.json', json_encode([
            'status' => $case['status'],
            'location_base' => $cross ? self::$target['url'] : 'self',
            'under_test' => self::underTestPrefix($case['surface']),
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        file_put_contents(self::$knox['log'], '');
        file_put_contents(self::$target['log'], '');

        $result = null;
        $error = null;
        try {
            $result = self::drive(self::client($case, $creds, self::$knox['url']), $case, $creds);
        } catch (ApiException $e) {
            $error = $e;
        }

        $knoxSeen = self::seen(self::$knox['log']);
        $targetSeen = $cross
            ? self::seen(self::$target['log'])
            : array_values(array_filter($knoxSeen, static fn (array $r): bool => $r['target']));
        $underTest = array_values(array_filter($knoxSeen, static fn (array $r): bool => !$r['target']));
        $targetOrigin = $cross ? self::$target['url'] : self::$knox['url'];

        self::assertCount(
            $case['expect']['target_requests'],
            $targetSeen,
            "the redirect target {$targetOrigin} received: " . json_encode($targetSeen),
        );
        self::assertCount(1, $underTest, 'origin A must see exactly the one request under test');

        if ($case['expect']['outcome'] === 'raw_3xx') {
            self::assertNull($error, 'want the 3xx returned raw, got ' . ($error?->getMessage() ?? ''));
            self::assertSame($case['status'], $result['status']);
            self::assertStringStartsWith($targetOrigin, $result['headers']['location'] ?? '');
            return;
        }
        self::assertNotNull($error, 'want redirect_refused, got a response');
        self::assertSame($case['status'], $error->statusCode);
        self::assertSame('redirect_refused', $error->errorCode);
        self::assertStringContainsString('never follow redirects', $error->getMessage());
        self::assertStringContainsString($targetOrigin, $error->getMessage());
        self::assertStringNotContainsString('PRESIGNED', $error->getMessage(), 'the full Location can carry a presigned signature');
    }

    public function testExchangeTokenRefusesARedirect(): void
    {
        file_put_contents(self::$dir . '/config.json', json_encode([
            'status' => 307,
            'location_base' => self::$target['url'],
            'under_test' => '/v1/oauth/token',
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        file_put_contents(self::$target['log'], '');

        try {
            KnoxCall::exchangeToken(['subject_token' => 'eyJ.SUBJECT.sig'], ['base_url' => self::$knox['url']]);
            self::fail('want redirect_refused');
        } catch (TokenExchangeException $e) {
            self::assertSame(307, $e->statusCode);
            self::assertSame('redirect_refused', $e->errorCode);
            self::assertStringContainsString(self::$target['url'], $e->getMessage());
        }
        self::assertSame([], self::seen(self::$target['log']), 'the subject token reached the redirect target');
    }

    /** Point the knox origin's request-under-test prefix at a 3xx to the target, and clear both logs. */
    private static function redirectUnder(string $underTest, int $status): void
    {
        file_put_contents(self::$dir . '/config.json', json_encode([
            'status' => $status,
            'location_base' => self::$target['url'],
            'under_test' => $underTest,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        file_put_contents(self::$knox['log'], '');
        file_put_contents(self::$target['log'], '');
    }

    private static function assertRefused(ApiException $e, int $status): void
    {
        self::assertSame($status, $e->statusCode);
        self::assertSame('redirect_refused', $e->errorCode);
        self::assertStringContainsString('never follow redirects', $e->getMessage());
        self::assertStringContainsString(self::$target['url'], $e->getMessage());
        self::assertStringNotContainsString('PRESIGNED', $e->getMessage(), 'the full Location can carry a presigned signature');
    }

    /** The claim handle redeems a one-time API key, so signup gets the same rule. */
    public function testSignupAndClaimRefuseARedirect(): void
    {
        self::redirectUnder('/v1/signup', 307);
        $base = ['base_url' => self::$knox['url']];
        try {
            KnoxCall::signup(['email' => 'owner@example.com', 'tenant_name' => 'Example'], $base);
            self::fail('signup: want redirect_refused');
        } catch (SignupException $e) {
            self::assertRefused($e, 307);
        }
        try {
            KnoxCall::claimSignup('claim_EXAMPLE_handle', $base);
            self::fail('claimSignup: want redirect_refused');
        } catch (SignupException $e) {
            self::assertRefused($e, 307);
        }
        self::assertSame([], self::seen(self::$target['log']), 'the redirect target received the signup or the claim handle');
    }

    /** The CLI's form POSTs carry an authorization code, device code or refresh token. */
    public function testCliFormPostRefusesARedirect(): void
    {
        self::redirectUnder('/oauth/token', 307);
        try {
            Common::postForm(new CurlTransport(), self::$knox['url'] . '/oauth/token', [
                'grant_type' => 'refresh_token',
                'refresh_token' => 'kcr_REFRESH_TOKEN_EXAMPLE',
            ]);
            self::fail('want a refusal');
        } catch (CliError $e) {
            self::assertStringContainsString('never follow redirects', $e->getMessage());
            self::assertStringContainsString(self::$target['url'], $e->getMessage());
            self::assertStringNotContainsString('PRESIGNED', $e->getMessage());
        }
        self::assertSame([], self::seen(self::$target['log']), 'the redirect target received the form');
    }

    /** The `knoxcall login` refresh grant posts a single-use refresh token. */
    public function testCredentialsFileRefreshRefusesARedirect(): void
    {
        self::redirectUnder('/oauth/token', 307);
        $path = self::$dir . '/credentials.json';
        CredentialsFile::writeProfile($path, 'default', [
            'tenant' => 'acme',
            'client_id' => 'kc_cli_client_EXAMPLE',
            'refresh_token' => 'kcr_REFRESH_TOKEN_EXAMPLE',
            'access_token' => 'kc_EXPIRED_EXAMPLE',
            'access_token_expires_at' => CredentialsFile::formatExpiry(microtime(true) - 60),
        ]);
        $client = new KnoxCall([
            'credentials' => new StoredCredentials($path),
            'tenant' => 'acme',
            'base_url' => self::$knox['url'],
            'retry_base_delay_ms' => 1,
            'retry_max_delay_ms' => 2,
        ]);
        try {
            $client->request('GET', '/v1/account');
            self::fail('want redirect_refused');
        } catch (ApiException $e) {
            self::assertRefused($e, 307);
        }
        self::assertSame([], self::seen(self::$target['log']), 'the redirect target received the refresh token');
    }
}
