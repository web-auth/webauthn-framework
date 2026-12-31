<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Policy;

use function in_array;
use function is_array;
use function is_string;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\PublicKeyCredentialCreationOptions;

/**
 * Decides whether a request body field can override the server-side default
 * for a given WebAuthn options field, and validates that an override value is
 * within the configured allow-list.
 *
 * Two equivalent ways to build a policy:
 *
 *   - Typed factory {@see self::fromRules()} with {@see ClientOverrideRule}
 *     value objects:
 *
 *         $policy = ClientOverridePolicy::fromRules(
 *             userVerification: ClientOverrideRule::restrictTo(['preferred', 'required']),
 *             extensions:       ClientOverrideRule::any(),
 *         );
 *
 *   - Nested-array form via {@see self::__construct()}:
 *
 *         $policy = new ClientOverridePolicy([
 *             'user_verification' => [
 *                 'enabled' => true,
 *                 'allowed_values' => ['preferred', 'required'],
 *             ],
 *             'extensions' => ['enabled' => true],
 *         ]);
 *
 * Both shapes are supported as first-class APIs; the constructor accepts
 * either typed {@see ClientOverrideRule} entries or the legacy
 * `{enabled, allowed_values?}` shape, on a per-field basis.
 *
 * Six fields are queryable through {@see self::canOverride()},
 * {@see self::isValueAllowed()} and {@see self::getEffectiveValue()}:
 *
 *   - `user_verification`
 *   - `authenticator_attachment`
 *   - `resident_key`
 *   - `attestation_conveyance`
 *   - `extensions`
 *   - `mediation`
 */
final readonly class ClientOverridePolicy
{
    /**
     * Extensions whose input changes how the response is verified: `appid` and `appidExclude` stand for another Relying
     * Party ID, and `payment` turns the ceremony into a Secure Payment Confirmation.
     */
    private const array SERVER_EXTENSIONS = ['appid', 'appidExclude', 'payment'];

    /**
     * @var array<string, ClientOverrideRule>
     */
    private array $rules;

    /**
     * @param array<string, ClientOverrideRule>|array<string, array{enabled: bool, allowed_values?: list<string>}> $policies
     *        Each entry can be either a {@see ClientOverrideRule} value object
     *        or a `{enabled: bool, allowed_values?: list<string>}` array. The
     *        two shapes can be mixed within the same call.
     */
    public function __construct(array $policies = [])
    {
        $rules = [];
        foreach ($policies as $field => $entry) {
            if ($entry instanceof ClientOverrideRule) {
                $rules[$field] = $entry;
                continue;
            }
            if (is_array($entry) && ($entry['enabled'] ?? false) === true) {
                $rules[$field] = new ClientOverrideRule($entry['allowed_values'] ?? null);
            }
        }

        $this->rules = $rules;
    }

    /**
     * Build a policy from typed {@see ClientOverrideRule} value objects, one
     * per overridable field. Pass `null` (the default) for fields the client
     * must NOT be able to override.
     *
     * An `$attestationConveyance` rule that accepts `none`, such as
     * {@see ClientOverrideRule::any()}, lets the client waive the attestation
     * the server requests: the attestation statement is then not verified
     * against the metadata, and the credential record keeps the attestation
     * type, trust path and AAGUID the authenticator claims. To let the client
     * ask for more attestation only, use
     * `ClientOverrideRule::restrictTo(['indirect', 'direct', 'enterprise'])`.
     * Whatever the rule, the client never replaces an `enterprise` conveyance
     * of the server, not even with `none`: see
     * {@see self::getEffectiveValue()}.
     *
     * The values of the `$extensions` rule are extension identifiers. Whatever
     * the rule, the client never adds `appid`, `appidExclude` nor `payment`:
     * see {@see self::getEffectiveExtensions()}.
     */
    public static function fromRules(
        ?ClientOverrideRule $userVerification = null,
        ?ClientOverrideRule $authenticatorAttachment = null,
        ?ClientOverrideRule $residentKey = null,
        ?ClientOverrideRule $attestationConveyance = null,
        ?ClientOverrideRule $extensions = null,
        ?ClientOverrideRule $mediation = null,
    ): self {
        $rules = array_filter([
            'user_verification' => $userVerification,
            'authenticator_attachment' => $authenticatorAttachment,
            'resident_key' => $residentKey,
            'attestation_conveyance' => $attestationConveyance,
            'extensions' => $extensions,
            'mediation' => $mediation,
        ], static fn (?ClientOverrideRule $rule): bool => $rule !== null);

        return new self($rules);
    }

    public function canOverride(string $field): bool
    {
        return isset($this->rules[$field]);
    }

    public function isValueAllowed(string $field, mixed $value): bool
    {
        if ($field === 'extensions' && in_array($value, self::SERVER_EXTENSIONS, true)) {
            return false;
        }

        $rule = $this->rules[$field] ?? null;

        return $rule !== null && $rule->isValueAllowed($value);
    }

    /**
     * Resolve the value to use for the given field: returns `$requestValue` if
     * the field is overridable AND the value passes the allow-list, otherwise
     * falls back to `$profileValue`.
     *
     * For the `attestation_conveyance` field, `$profileValue` has to be the
     * conveyance the server chose, not `null`: an `enterprise` conveyance is
     * the decision of the server alone and is kept whatever the client asks
     * for and whatever the rule accepts, `none` included. The trust anchors
     * pinned for the enterprise attestations apply under that conveyance
     * only: a client that obtained `indirect` or `direct` would have its
     * attestation verified against the root certificates of the Metadata
     * Statements instead, and one that obtained `none` would not have it
     * verified at all.
     */
    public function getEffectiveValue(string $field, mixed $requestValue, mixed $profileValue): mixed
    {
        if ($requestValue === null) {
            return $profileValue;
        }

        if ($field === 'attestation_conveyance'
            && $profileValue === PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE
        ) {
            return $profileValue;
        }

        if (! $this->isValueAllowed($field, $requestValue)) {
            return $profileValue;
        }

        return $requestValue;
    }

    /**
     * Resolve the extensions to use. The extensions set by the server are never removed nor replaced: when the
     * `extensions` field is overridable, the client may only add extensions the server did not set and whose
     * identifier the rule accepts: `ClientOverrideRule::restrictTo(['credProps'])` lets it add `credProps` and nothing
     * else. A client that sends no extensions, or an empty object, therefore gets the extensions of the server, and an
     * extension input that the server relies on during the ceremony, such as the Secure Payment Confirmation `payment`
     * input, stays in the stored options.
     *
     * The `appid`, `appidExclude` and `payment` extensions change how the response is verified: the server alone sets
     * them, and the client never adds them, not even when the rule accepts any extension or names them.
     *
     * @param array<array-key, mixed>|null $clientExtensions Extension inputs sent by the client, by identifier
     */
    public function getEffectiveExtensions(
        ?array $clientExtensions,
        AuthenticationExtensions $serverExtensions
    ): AuthenticationExtensions {
        if ($clientExtensions === null || ! $this->canOverride('extensions')) {
            return $serverExtensions;
        }

        $extensions = array_values($serverExtensions->extensions);
        foreach ($clientExtensions as $name => $value) {
            if (! is_string($name)
                || $serverExtensions->has($name)
                || ! $this->isValueAllowed('extensions', $name)
            ) {
                continue;
            }
            $extensions[] = AuthenticationExtension::create($name, $value);
        }

        return AuthenticationExtensions::create($extensions);
    }
}
