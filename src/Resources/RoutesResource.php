<?php

declare(strict_types=1);

namespace KnoxCall\Resources;

use KnoxCall\KnoxCall;

class RoutesResource
{
    use UnwrapsEnvelope;

    public function __construct(private readonly KnoxCall $client) {}

    /**
     * Paginated. Params: page (default 1), per_page (default 20, max 100),
     * plus endpoint filters.
     *
     * @return array{data: list<array<string, mixed>>, meta: array{total: int, page: int, per_page: int, total_pages: int, request_id: string}}
     */
    public function list(array $params = []): array
    {
        return $this->client->request('GET', '/v1/routes', $params ?: null);
    }

    /**
     * Yield every route, walking pages transparently.
     *
     * @return \Generator<int, array<string, mixed>>
     */
    public function iterate(array $params = []): \Generator
    {
        return self::iteratePages($params, fn (array $p): array => $this->list($p));
    }

    public function get(string $routeId): array
    {
        return self::data($this->client->request('GET', '/v1/routes/' . rawurlencode($routeId)));
    }

    public function create(array $input): array
    {
        return self::data($this->client->request('POST', '/v1/routes', null, $input));
    }

    /**
     * A route that carries a standing `decrypt` or `detokenize` field action is
     * destination-locked: storing a destination URL it does not already store
     * (`target_base_url`, or a `method_configs[].target_url`), or switching on
     * one it stores but does not send to (a disabled environment, an idle
     * method target), or sending it through an `egress_server_id` /
     * `data_plane_node_id` it does not already send through, answers 403 unless
     * the credential holds the action's own permission (`transit:decrypt` /
     * `vault:detokenize`). A token issued to a person is always refused
     * (`forbidden`); a narrowed OAuth token without the scope gets
     * `insufficient_scope`. Nothing is written; do not retry it unchanged.
     * A body that sets `data_plane_node_id` can also answer 409
     * `data_plane_node_changed`: that VPN connection was re-pointed while the
     * request was being checked, and nothing was written; re-read it and retry.
     * See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
     * A credential-shaped literal in `inject_headers_json` / `inject_body_json`
     * (or a `method_configs` copy of either), or any literal under a header
     * whose name always carries a credential, answers 400 `inline_credential`,
     * and nothing is written. See upsertEnvironment() and sdk/PARITY.md §11.
     *
     * A destination read back as "" is WITHHELD (it carries a credential that
     * cannot be removed without changing where requests go). Sending the read
     * back must not clear it: `target_base_url` null, "" or blank, or a
     * `method_configs` entry for a withheld method with `target_url` empty or
     * absent, answers 400 `validation_error` and nothing is written
     * (sdk/PARITY.md, row 3-853 fold 2).
     *
     * A destination (`target_base_url`, a `method_configs` `target_url`) may
     * reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
     * `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
     * request and logs only the reference, and that parameter is always sent
     * after the caller's own query. Credential material in a destination's path
     * or query, or a reference anywhere else, answers 400 `inline_credential`.
     * See sdk/PARITY.md ("A route's destination references a Secret").
     *
     * `signature_tolerance_sec` and the `rate_limit_requests` /
     * `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
     * 2147483647. A value the server cannot store as one answers 400
     * `validation_error` and nothing is written, not even the name or slug; do
     * not retry it unchanged. See sdk/PARITY.md ("The four integer caller
     * controls are 32-bit").
     */
    public function update(string $routeId, array $input): array
    {
        return self::data($this->client->request('PATCH', '/v1/routes/' . rawurlencode($routeId), null, $input));
    }

    /** @return array{deleted: bool} */
    public function delete(string $routeId): array
    {
        return self::data($this->client->request('DELETE', '/v1/routes/' . rawurlencode($routeId)));
    }

    /**
     * Paginated request logs. Params: page, per_page, plus filters.
     *
     * @return array{data: list<array<string, mixed>>, meta: array{total: int, page: int, per_page: int, total_pages: int, request_id: string}}
     */
    public function getLogs(string $routeId, array $params = []): array
    {
        return $this->client->request('GET', '/v1/routes/' . rawurlencode($routeId) . '/logs', $params ?: null);
    }

    /** @return list<array<string, mixed>> bare array — no pagination */
    public function listEnvironments(string $routeId): array
    {
        return self::data($this->client->request('GET', '/v1/routes/' . rawurlencode($routeId) . '/environments'));
    }

    /**
     * A route that carries a standing `decrypt` or `detokenize` field action is
     * destination-locked: storing a destination URL it does not already store
     * (`target_base_url`, or a `method_configs[].target_url`), or switching on
     * one it stores but does not send to (a disabled environment, an idle
     * method target), answers 403 unless
     * the credential holds the action's own permission (`transit:decrypt` /
     * `vault:detokenize`). A token issued to a person is always refused
     * (`forbidden`); a narrowed OAuth token without the scope gets
     * `insufficient_scope`. Nothing is written; do not retry it unchanged.
     * See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
     *
     * A credential-shaped literal in `inject_headers_json` / `inject_body_json`
     * (`Bearer sk_live_...`, a vendor token, PEM private key material), or any
     * literal under a header whose name always carries a credential
     * (`Authorization`, `Cookie`, `X-Api-Key`, any `*-Api-Key`, ...), answers
     * 400 `inline_credential`: an ApiException whose `errorCode` is
     * `inline_credential`, and nothing is written. Reference a secret instead
     * (`Bearer {{secret:NAME}}`). A value stored before that check is refused
     * too when it is written back unchanged. See sdk/PARITY.md §11.
     *
     * A destination (`target_base_url`, a `method_configs` `target_url`) may
     * reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
     * `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
     * request and logs only the reference, and that parameter is always sent
     * after the caller's own query. Credential material in a destination's path
     * or query, or a reference anywhere else, answers 400 `inline_credential`.
     * See sdk/PARITY.md ("A route's destination references a Secret").
     *
     * A pack's placeholder upstream (`your-store.com`, `your-org.okta.com`, ...: a
     * host a pack ships for you to replace, which belongs to whoever claims it) is
     * never served. Enabling an environment whose stored target is still one, or
     * writing one into an environment that is enabled, answers 400
     * `validation_error` naming the missing Target URL, and nothing is written. Set
     * your own `target_base_url` with `enabled: true` in the same call. See
     * sdk/PARITY.md ("Pack placeholder upstreams").
     *
     * `signature_tolerance_sec` and the `rate_limit_requests` /
     * `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
     * 2147483647. A value the server cannot store as one answers 400
     * `validation_error` and nothing is written; do not retry it unchanged.
     * See sdk/PARITY.md ("The four integer caller controls are 32-bit").
     */
    public function upsertEnvironment(string $routeId, string $envName, array $input): array
    {
        return self::data($this->client->request('PUT', '/v1/routes/' . rawurlencode($routeId) . '/environments/' . rawurlencode($envName), null, $input));
    }

    /** @return array{deleted: bool} */
    public function deleteEnvironment(string $routeId, string $envName): array
    {
        return self::data($this->client->request('DELETE', '/v1/routes/' . rawurlencode($routeId) . '/environments/' . rawurlencode($envName)));
    }

    // -- Relay field-actions (declarative field-level encrypt/decrypt/tokenize) --

    /** @return list<array<string, mixed>> bare array — no pagination */
    public function listActions(string $routeId): array
    {
        return self::data($this->client->request('GET', '/v1/routes/' . rawurlencode($routeId) . '/actions'));
    }

    /**
     * @param array{direction: string, action: string, selectors: array<string>,
     *              key_name?: string, data_role?: string, content_type?: string,
     *              sort_order?: int} $input direction: request|response;
     *              action: encrypt|decrypt|tokenize|detokenize
     */
    public function createAction(string $routeId, array $input): array
    {
        return self::data($this->client->request('POST', '/v1/routes/' . rawurlencode($routeId) . '/actions', null, $input));
    }

    /** @return array{deleted: string} the deleted action id */
    public function deleteAction(string $routeId, string $actionId): array
    {
        return self::data($this->client->request('DELETE', '/v1/routes/' . rawurlencode($routeId) . '/actions/' . rawurlencode($actionId)));
    }
}
