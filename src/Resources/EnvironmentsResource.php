<?php

declare(strict_types=1);

namespace KnoxCall\Resources;

use KnoxCall\KnoxCall;

class EnvironmentsResource
{
    use UnwrapsEnvelope;

    public function __construct(private readonly KnoxCall $client) {}

    /** @return list<array<string, mixed>> bare array — no pagination */
    public function list(): array
    {
        return self::data($this->client->request('GET', '/v1/environments'));
    }

    /**
     * A route can hold a configuration for a name that has no environment yet
     * (stored, serving nothing). Creating the name switches it on, so when such
     * a route carries a standing `decrypt` or `detokenize` field action and the
     * configuration sends somewhere the route does not already send, this
     * answers 403 unless the credential holds the action's own permission
     * (`transit:decrypt` / `vault:detokenize`). A token issued to a person is
     * always refused (`forbidden`); a narrowed OAuth token without the scope
     * gets `insufficient_scope`. Nothing is created; do not retry it unchanged.
     * See sdk/PARITY.md ("Creating or renaming onto an environment name").
     *
     * `is_default => true` makes the new environment the default, which clears
     * the current default's flag, so it needs `environment:update` as well as
     * `environment:create`; a key without it gets 403 `forbidden` and nothing is
     * created. `is_default` must be a PHP bool: any other value (`'false'`, `1`)
     * is a 400 `validation_error`. See sdk/PARITY.md ("Making an environment
     * the default").
     */
    public function create(array $input): array
    {
        return self::data($this->client->request('POST', '/v1/environments', null, $input));
    }

    /**
     * Renaming onto a name brings it into existence, exactly as create() does,
     * and can answer the same 403 (see create()). A change that keeps the name
     * never asks. `is_default` must be a PHP bool (anything else is a 400
     * `validation_error`); omit it to leave the flag unchanged.
     */
    public function update(string $envId, array $input): array
    {
        return self::data($this->client->request('PATCH', '/v1/environments/' . rawurlencode($envId), null, $input));
    }

    /** @return array{deleted: bool} */
    public function delete(string $envId): array
    {
        return self::data($this->client->request('DELETE', '/v1/environments/' . rawurlencode($envId)));
    }
}
