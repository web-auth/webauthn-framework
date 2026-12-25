<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use Cose\Algorithms;
use function count;
use LogicException;
use Psr\Clock\ClockInterface;
use function sprintf;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Dto\PublicKeyCredentialCreationOptionsRequest;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Guesser\UserEntityGuesser;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CredentialRecord;
use Webauthn\Exception\InvalidDataException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Fluent builder for `PublicKeyCredentialCreationOptions` responses, returned by
 * {@see WebauthnOptionsResponse::forCreation()}.
 *
 * Required pieces (`rpId` and either a `PublicKeyCredentialUserEntity` or a
 * {@see UserEntityGuesser}) are passed straight to the constructor by the
 * factory; everything else is optional and has a sensible default.
 */
final class WebauthnCreationOptionsBuilder extends AbstractWebauthnOptionsBuilder
{
    private const MAX_SPC_EXCLUDED_CREDENTIALS = 64;

    private ?AuthenticatorSelectionCriteria $authenticatorSelection = null;

    /**
     * @var list<PublicKeyCredentialParameters>
     */
    private array $pubKeyCredParams;

    private ?string $mediation = null;

    private bool $hideExistingCredentials = false;

    private ?string $rpName = null;

    public function __construct(
        OptionsStorage $storage,
        SerializerInterface $serializer,
        ValidatorInterface $validator,
        CredentialRecordRepositoryInterface $credentialRepository,
        private readonly string $rpId,
        private readonly PublicKeyCredentialUserEntity|UserEntityGuesser $userOrGuesser,
        ?ClockInterface $clock = null,
    ) {
        parent::__construct($storage, $serializer, $validator, $credentialRepository, $clock);
        $this->pubKeyCredParams = self::defaultPubKeyCredParams();
    }

    public function withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria $authenticatorSelection): static
    {
        $clone = clone $this;
        $clone->authenticatorSelection = $authenticatorSelection;

        return $clone;
    }

    /**
     * Override the human-palatable Relying Party name advertised to the user
     * agent during the creation ceremony. Defaults to the `rpId` passed to
     * {@see WebauthnOptionsResponse::forCreation()}: per W3C IDL
     * `PublicKeyCredentialEntity.name` is required, and SimpleWebAuthn's
     * browser bindings refuse to register when it is missing, even though
     * recent Chrome / Firefox builds tolerate the absence.
     *
     * The default comes from the serialized options, which write the `rpId` when the name is empty: the builder
     * leaves the name empty unless this method sets it, as the name has been deprecated since 5.3.0 and setting it
     * raises that deprecation.
     */
    public function withRpName(string $rpName): static
    {
        $clone = clone $this;
        $clone->rpName = $rpName;

        return $clone;
    }

    /**
     * @param list<PublicKeyCredentialParameters> $params
     */
    public function withPubKeyCredParams(array $params): static
    {
        $clone = clone $this;
        $clone->pubKeyCredParams = array_values($params);

        return $clone;
    }

    public function withMediation(?string $mediation): static
    {
        $clone = clone $this;
        $clone->mediation = $mediation;

        return $clone;
    }

    public function withHideExistingCredentials(bool $hide = true): static
    {
        $clone = clone $this;
        $clone->hideExistingCredentials = $hide;

        return $clone;
    }

    protected function resolveUserEntity(Request $request): PublicKeyCredentialUserEntity
    {
        $userEntity = self::resolveStaticOrGuessed($this->userOrGuesser, $request);

        return $userEntity ?? throw new LogicException('A user entity is required for creation options.');
    }

    protected function parseClientRequest(Request $request): PublicKeyCredentialCreationOptionsRequest
    {
        return $this->parseDto($request, PublicKeyCredentialCreationOptionsRequest::class);
    }

    protected function assembleOptions(
        Request $request,
        ?PublicKeyCredentialUserEntity $userEntity,
        ?object $optionsRequest,
    ): PublicKeyCredentialOptions {
        $userEntity ?? throw new LogicException('A user entity is required for creation options.');

        $excludeCredentials = $this->excludeCredentials($userEntity);

        $authenticatorSelection = $this->authenticatorSelection;
        $attestation = $this->attestation;
        $extensions = $this->extensions;
        $mediation = $this->mediation;

        if ($this->clientOverridePolicy !== null && $optionsRequest instanceof PublicKeyCredentialCreationOptionsRequest) {
            $authenticatorSelection = $this->mergeAuthenticatorSelection($optionsRequest, $this->clientOverridePolicy);

            /** @var ?string $attestation */
            $attestation = $this->clientOverridePolicy->getEffectiveValue(
                'attestation_conveyance',
                $optionsRequest->attestation,
                $attestation,
            );

            /** @var ?string $mediation */
            $mediation = $this->clientOverridePolicy->getEffectiveValue(
                'mediation',
                $optionsRequest->mediation,
                $mediation,
            );

            $extensions = $this->mergeExtensions(
                $optionsRequest->extensions,
                $this->clientOverridePolicy,
                $extensions,
            ) ?? $extensions;
        }

        return PublicKeyCredentialCreationOptions::create(
            rp: PublicKeyCredentialRpEntity::create($this->rpName ?? '', $this->rpId),
            user: $userEntity,
            challenge: random_bytes($this->challengeLength),
            pubKeyCredParams: $this->pubKeyCredParams,
            authenticatorSelection: $authenticatorSelection,
            attestation: $attestation,
            excludeCredentials: $excludeCredentials,
            timeout: $this->timeout,
            extensions: $extensions,
            hints: $this->hints,
            mediation: $mediation,
            attestationFormats: $this->attestationFormats,
        );
    }

    /**
     * @return list<PublicKeyCredentialDescriptor>
     */
    private function excludeCredentials(PublicKeyCredentialUserEntity $userEntity): array
    {
        if ($this->spcContext === null) {
            return $this->hideExistingCredentials ? [] : array_values(array_map(
                static fn (CredentialRecord $record): PublicKeyCredentialDescriptor => $record->getPublicKeyCredentialDescriptor(),
                $this->credentialRepository->findAllForUserEntity($userEntity),
            ));
        }

        ! $this->hideExistingCredentials || throw new LogicException('SPC registration requires the existing credentials.');
        $records = $this->credentialRepository->findAllForUserEntity($userEntity);
        count($records) <= self::MAX_SPC_EXCLUDED_CREDENTIALS || throw InvalidDataException::create(null, sprintf(
            'Chrome supports at most %d excluded credentials for SPC registration.',
            self::MAX_SPC_EXCLUDED_CREDENTIALS,
        ));
        $descriptors = [];
        foreach ($records as $record) {
            ($record instanceof CredentialRecord
                && $record->type === PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY
                && $record->publicKeyCredentialId !== '' && hash_equals($userEntity->id, $record->userHandle)
                && ($record->rpId === null || $record->rpId === $this->rpId))
                || throw InvalidDataException::create(null, 'Invalid SPC registration credential inventory.');
            $descriptor = $record->getPublicKeyCredentialDescriptor();
            ($descriptor->type === PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY
                && hash_equals($record->publicKeyCredentialId, $descriptor->id))
                || throw InvalidDataException::create(null, 'Invalid SPC registration exclusion descriptor.');
            $descriptors[] = $descriptor;
        }

        return $descriptors;
    }

    /**
     * @return list<PublicKeyCredentialParameters>
     */
    private static function defaultPubKeyCredParams(): array
    {
        return [
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES256),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_RS256),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_EDDSA),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES384),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES512),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_PS256),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_RS384),
            PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_RS512),
        ];
    }

    /**
     * Each member keeps the value set with {@see self::withAuthenticatorSelectionCriteria()}, or the WebAuthn default
     * when no criteria were set, unless the client sent a value that the override policy allows for that very member.
     * Overriding the authenticator attachment or the resident key therefore never resets the user verification
     * requirement of the server. When the client changes no member, the criteria of the server are kept as they are.
     */
    private function mergeAuthenticatorSelection(
        PublicKeyCredentialCreationOptionsRequest $optionsRequest,
        ClientOverridePolicy $policy,
    ): ?AuthenticatorSelectionCriteria {
        $serverCriteria = $this->authenticatorSelection ?? AuthenticatorSelectionCriteria::create();

        /** @var ?string $authenticatorAttachment */
        $authenticatorAttachment = $policy->getEffectiveValue(
            'authenticator_attachment',
            $optionsRequest->authenticatorAttachment,
            $serverCriteria->authenticatorAttachment,
        );
        /** @var string $userVerification */
        $userVerification = $policy->getEffectiveValue(
            'user_verification',
            $optionsRequest->userVerification,
            $serverCriteria->userVerification,
        );
        /** @var ?string $residentKey */
        $residentKey = $policy->getEffectiveValue(
            'resident_key',
            $optionsRequest->residentKey,
            $serverCriteria->residentKey,
        );

        if ($authenticatorAttachment === $serverCriteria->authenticatorAttachment
            && $userVerification === $serverCriteria->userVerification
            && $residentKey === $serverCriteria->residentKey
        ) {
            return $this->authenticatorSelection;
        }

        return AuthenticatorSelectionCriteria::create($authenticatorAttachment, $userVerification, $residentKey);
    }
}
