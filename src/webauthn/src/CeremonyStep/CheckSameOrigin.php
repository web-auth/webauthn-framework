<?php

declare(strict_types=1);

namespace Webauthn\CeremonyStep;

use function is_array;
use function sprintf;
use function strtolower;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

/**
 * Accepts an HTTPS origin whose host is the host of the request, and is the Relying Party ID or one of its subdomains:
 * the origin check of a Relying Party that sets no allowed origins. The host of the request comes from the client, so
 * it is not enough on its own: a related origin outside the Relying Party ID needs allowed origins. The port is not
 * compared, because the verifiers receive the host of the request without its port. An origin without a host, such as
 * the facet of a native application, is refused: such origins need allowed origins.
 *
 * @see https://www.w3.org/TR/webauthn-3/#sctn-validating-origin
 */
final readonly class CheckSameOrigin implements CeremonyStep
{
    public function process(
        CredentialRecord $credentialRecord,
        AuthenticatorAssertionResponse|AuthenticatorAttestationResponse $authenticatorResponse,
        PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions,
        ?string $userHandle,
        string $host
    ): void {
        $origin = parse_url($authenticatorResponse->clientDataJSON->origin);
        (is_array($origin) && isset($origin['host'])) || throw AuthenticatorResponseVerificationException::create(
            'Invalid origin. Unable to parse the origin.'
        );
        ($origin['scheme'] ?? '') === 'https' || throw AuthenticatorResponseVerificationException::create(
            'Invalid scheme. HTTPS required.'
        );
        strtolower($origin['host']) === strtolower($host) || throw AuthenticatorResponseVerificationException::create(
            sprintf(
                'Invalid origin. Without allowed origins, only an HTTPS origin on the host of the request ("%s") is accepted.',
                $host
            )
        );
        $rpId = $publicKeyCredentialOptions->rpId ?? $publicKeyCredentialOptions->rp->id ?? $host;
        str_ends_with(
            '.' . strtolower($origin['host']),
            '.' . strtolower($rpId)
        ) || throw AuthenticatorResponseVerificationException::create(
            sprintf(
                'Invalid origin. Without allowed origins, the host of the origin must be the Relying Party ID ("%s") or one of its subdomains.',
                $rpId
            )
        );
    }
}
