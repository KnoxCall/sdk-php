<?php

declare(strict_types=1);

namespace KnoxCall\Resources;

use KnoxCall\KnoxCall;

/**
 * Request Logs — the per-call proxy log, and Merkle inclusion proofs.
 *
 * Distinct from {@see AuditLogsResource}, which is the CHANGE log (who edited
 * what). This is the record of requests that went THROUGH the proxy, and
 * {@see self::proof()} is the evidence that a given entry existed, unaltered,
 * when it was anchored.
 */
class LogsResource
{
    use UnwrapsEnvelope;

    public function __construct(private readonly KnoxCall $client) {}

    /**
     * One page of the request log feed. Params: cursor, limit, route_id,
     * status_code.
     *
     * Keyset, not offset: ordering is ascending `cursor` and stable across
     * calls. Delivery is AT LEAST ONCE — dedupe on `request_id`.
     * `meta.next_cursor` is OPAQUE; pass it back verbatim. A null
     * `next_cursor` means the feed is drained to the watermark, NOT that it
     * has ended.
     *
     * Captured request/response BODIES are never returned here at any
     * permission level. The identity fields (`src_ip`, `matched_client_id`,
     * `identification_method`) require `log:read_identity` and are ABSENT
     * rather than null when denied; `meta._redacted` says so.
     *
     * @return array{data: list<array<string, mixed>>, meta: array{next_cursor: ?string, limit: int, delivery: string, dedupe_on: string, watermark_seconds: int}}
     */
    public function list(array $params = []): array
    {
        return $this->client->request('GET', '/v1/logs', $params ?: null);
    }

    /**
     * Yield every row, walking the cursor until the feed is drained to the
     * watermark.
     *
     * @return \Generator<int, array<string, mixed>>
     */
    public function iterate(array $params = []): \Generator
    {
        return self::iterateCursor($params, fn (array $p): array => $this->list($p));
    }

    /**
     * One request by its `request_id` (the `X-Request-Id` header value).
     *
     * @return array<string, mixed>
     */
    public function get(string $requestId): array
    {
        return self::data($this->client->request('GET', '/v1/logs/' . rawurlencode($requestId)));
    }

    /**
     * Merkle inclusion proof for one request.
     *
     * Returns for every outcome — read `anchored` and `verified` rather than
     * catching.
     *
     * One call checks your OWN row: that it still hashes to the leaf the
     * anchor committed for it, that the path from it reaches the anchored
     * root, and that the anchored range has not grown. It does not check the
     * other rows in the range, so a change to another row does not show in
     * this call's answer.
     *
     * `"root_mismatch"` means your row was ALTERED after anchoring (on an
     * older anchor with no stored tree yet, the whole range is rebuilt
     * instead, so it can be any row in the range): a tamper indication. Its
     * `recomputed_root` is the root your row produces now, folded with the
     * anchored path (on an older anchor with no stored tree yet, the root
     * the whole range produces now). `"chain_unverified"` is a tamper indication too: the
     * anchor's own row no longer verifies against the audit chain, and the
     * result then has NO `anchor` key even though `anchored` is true.
     * `"stored_tree_missing"` is a tamper indication too: the anchor recorded
     * that its Merkle tree was stored with it, and that stored tree is gone
     * while rows it covers still exist. Retention removes a stored tree only
     * once none of its rows is left, so it is NOT retention, and KnoxCall's
     * operators are alerted.
     * `verified: false` with `reason: "range_incomplete"` reaches only an
     * older anchor with no stored tree yet whose rows were since deleted by
     * retention, and is NOT a sign of tampering. A proof is never returned
     * alongside a failed verification.
     *
     * @return array<string, mixed>
     */
    public function proof(string $requestId): array
    {
        return self::data($this->client->request('GET', '/v1/logs/' . rawurlencode($requestId) . '/proof'));
    }
}
