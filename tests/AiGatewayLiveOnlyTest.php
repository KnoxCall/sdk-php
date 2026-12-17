<?php

declare(strict_types=1);

namespace KnoxCall\Tests;

use KnoxCall\KnoxCall;
use KnoxCall\PermissionDeniedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * AI Gateway control plane in Test mode — wave-3 row 3-87 (sdk/PARITY.md §11).
 *
 * Gateways, agents, agent tokens and the firewall/PII policies are not
 * partitioned by mode on the server: each tenant has ONE copy, the one Live
 * traffic uses. So a Test-mode credential reads them and is refused
 * `403 ai_gateway_live_only` on every write. MCP servers ARE partitioned, so
 * their writes still answer.
 *
 * The SDK needs no code for this — ApiException::fromResponse keys on STATUS
 * (PARITY §16) — so this pins what a caller sees: a PermissionDeniedException
 * carrying the code and the request id, sent once, while a read through the
 * same client still unwraps the real {data, meta} envelope.
 */
final class AiGatewayLiveOnlyTest extends TestCase
{
    private MockTransport $t;
    private KnoxCall $client;

    private const LIVE_ONLY = [
        'error' => [
            'type' => 'ai_gateway_live_only',
            'message' => 'AI Gateway configuration (gateways, agents, agent tokens, firewall and PII policies) '
                . 'is shared with Live mode, so a Test-mode credential can read it but not change it. '
                . 'Make this change with a Live API key on api.knoxcall.com.',
            'request_id' => 'req_live_only',
        ],
    ];

    protected function setUp(): void
    {
        $this->t = new MockTransport();
        // Pre-acquired kc_ token: request #N is API call #N (no token round trip).
        $this->client = new KnoxCall([
            'tenant' => 'acme',
            'api_key' => 'kc_test_x',
            'transport' => $this->t,
            'retry_base_delay_ms' => 0,
            'base_url' => 'https://sandbox.example.test',
            'proxy_base_url' => 'https://sandbox-acme.example.test',
        ]);
    }

    /** @return array<string, array{callable(KnoxCall): mixed}> */
    public static function refusedWrites(): array
    {
        return [
            'createGateway' => [fn (KnoxCall $c) => $c->aiGateway->createGateway(['name' => 'Prod', 'slug' => 'prod'])],
            'updateGateway' => [fn (KnoxCall $c) => $c->aiGateway->updateGateway('gw_1', ['name' => 'Prod 2'])],
            'deleteGateway' => [fn (KnoxCall $c) => $c->aiGateway->deleteGateway('gw_1')],
            'createAgent' => [fn (KnoxCall $c) => $c->aiGateway->createAgent('gw_1', ['name' => 'Copilot', 'slug' => 'copilot'])],
            'updateAgent' => [fn (KnoxCall $c) => $c->aiGateway->updateAgent('ag_live', ['firewall_policy_id' => null])],
            'deleteAgent' => [fn (KnoxCall $c) => $c->aiGateway->deleteAgent('ag_live')],
            'mintToken' => [fn (KnoxCall $c) => $c->aiGateway->mintToken('ag_live', ['kind' => 'agent'])],
            'revokeToken' => [fn (KnoxCall $c) => $c->aiGateway->revokeToken('ag_live', 'tok_1')],
            'revokeGatewayToken' => [fn (KnoxCall $c) => $c->aiGateway->revokeGatewayToken('gw_1', 'tok_1')],
            'deleteFirewallPolicy' => [fn (KnoxCall $c) => $c->aiGateway->deleteFirewallPolicy('fp_1')],
            'deletePiiPolicy' => [fn (KnoxCall $c) => $c->aiGateway->deletePiiPolicy('pp_1')],
            'deletePiiRecognizer' => [fn (KnoxCall $c) => $c->aiGateway->deletePiiRecognizer('rc_1')],
        ];
    }

    #[DataProvider('refusedWrites')]
    public function testATestModeWriteIsATypedLiveOnlyRefusalSentOnce(callable $call): void
    {
        $this->t->queueJson(403, self::LIVE_ONLY, ['x-request-id' => 'req_live_only']);

        try {
            $call($this->client);
            self::fail('the write resolved; the server refused it');
        } catch (PermissionDeniedException $e) {
            self::assertSame(403, $e->statusCode);
            self::assertSame('ai_gateway_live_only', $e->errorCode);
            self::assertSame('req_live_only', $e->requestId);
        }
        // A 403 is not retryable: the same Test credential gets the same answer.
        self::assertCount(1, $this->t->requests);
    }

    public function testAReadThroughTheSameTestModeClientStillReturnsTheRow(): void
    {
        $this->t->queueJson(200, ['data' => ['id' => 'ag_live', 'firewall_policy_id' => 'fp_1'], 'meta' => ['request_id' => 'req_read']]);

        $agent = $this->client->aiGateway->getAgent('ag_live');

        self::assertSame('ag_live', $agent['id']);
        self::assertSame('fp_1', $agent['firewall_policy_id']);
    }

    public function testAnMcpServerWriteIsNotRefused(): void
    {
        $this->t->queueJson(200, ['data' => ['id' => 'mcp_test', 'name' => 'tools'], 'meta' => ['request_id' => 'req_mcp']]);

        $server = $this->client->aiGateway->updateMcpServer('mcp_test', ['name' => 'tools']);

        self::assertSame('mcp_test', $server['id']);
    }
}
