<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use function array_key_exists;
use function gettype;
use InvalidArgumentException;
use Psr\EventDispatcher\EventDispatcherInterface;
use function sprintf;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Event\PublicKeyCredentialCreationOptionsCreatedEvent;
use Webauthn\Event\CanDispatchEvents;
use Webauthn\Event\NullEventDispatcher;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

final class PublicKeyCredentialCreationOptionsFactory implements CanDispatchEvents
{
    private EventDispatcherInterface $eventDispatcher;

    /**
     * @param array<string, array{rp: array{name: string, id: ?string}, challenge_length: int, timeout?: ?int, attestation_conveyance?: ?string, authenticator_selection_criteria: array{authenticator_attachment: ?string, user_verification: ?string, resident_key: ?string}, public_key_credential_parameters: list<int>, extensions: array<string, mixed>, conditional_create?: bool}> $profiles
     */
    public function __construct(
        private readonly array $profiles,
    ) {
        $this->eventDispatcher = new NullEventDispatcher();
    }

    public function setEventDispatcher(EventDispatcherInterface $eventDispatcher): void
    {
        $this->eventDispatcher = $eventDispatcher;
    }

    /**
     * @param PublicKeyCredentialDescriptor[] $excludeCredentials
     */
    public function create(
        string $key,
        PublicKeyCredentialUserEntity $userEntity,
        array $excludeCredentials = [],
        null|AuthenticatorSelectionCriteria $authenticatorSelection = null,
        null|string $attestationConveyance = null,
        null|AuthenticationExtensions $AuthenticationExtensions = null,
        null|string $mediation = null,
    ): PublicKeyCredentialCreationOptions {
        $profile = $this->getProfile($key);

        $timeout = $profile['timeout'] ?? null;
        $timeout === null || $timeout > 1 || throw new InvalidArgumentException(sprintf(
            'The profile with key "%s" has an invalid timeout value. Expected a positive integer greater than 0, got "%s".',
            $key,
            gettype($timeout)
        ));
        $attestation = $attestationConveyance ?? $profile['attestation_conveyance'] ?? null;

        // The legacy `conditional_create: true` profile flag stays as a shortcut and feeds the new
        // `mediation` mechanism: an explicit per-request mediation always wins, otherwise the profile
        // default applies.
        $effectiveMediation = $mediation
            ?? ($profile['conditional_create'] ?? false
                ? PublicKeyCredentialCreationOptions::MEDIATION_CONDITIONAL
                : null);

        /** @var int<1, max> $challengeLength */
        $challengeLength = $profile['challenge_length'];
        $options = PublicKeyCredentialCreationOptions
            ::create(
                $this->createRpEntity($profile),
                $userEntity,
                random_bytes($challengeLength),
                $this->createCredentialParameters($profile),
                authenticatorSelection: $authenticatorSelection ?? $this->getAuthenticatorSelectionCriteria($key),
                attestation: $attestation,
                excludeCredentials: $excludeCredentials,
                timeout: $timeout,
                extensions: $AuthenticationExtensions ?? $this->createExtensions($profile),
                mediation: $effectiveMediation,
            );
        $this->eventDispatcher->dispatch(PublicKeyCredentialCreationOptionsCreatedEvent::create($options));

        return $options;
    }

    /**
     * Authenticator selection criteria configured for the profile, before any value sent by the client. A caller that
     * lets the client override some members starts from these criteria, so that the other members keep the value of
     * the profile.
     */
    public function getAuthenticatorSelectionCriteria(string $key): AuthenticatorSelectionCriteria
    {
        return $this->createAuthenticatorSelectionCriteria($this->getProfile($key));
    }

    /**
     * Attestation conveyance configured for the profile, before any value sent by the client. A caller that lets the
     * client override it hands this one to the override policy, which never lets the client replace an "enterprise"
     * conveyance.
     */
    public function getAttestationConveyance(string $key): ?string
    {
        return $this->getProfile($key)['attestation_conveyance'] ?? null;
    }

    /**
     * Extensions configured for the profile, before any extension sent by the client. A caller that lets the client
     * add extensions starts from these ones, which the client can neither remove nor replace.
     */
    public function getExtensions(string $key): AuthenticationExtensions
    {
        return $this->createExtensions($this->getProfile($key));
    }

    /**
     * @return array{rp: array{name: string, id: ?string}, challenge_length: int, timeout?: ?int, attestation_conveyance?: ?string, authenticator_selection_criteria: array{authenticator_attachment: ?string, user_verification: ?string, resident_key: ?string}, public_key_credential_parameters: list<int>, extensions: array<string, mixed>, conditional_create?: bool}
     */
    private function getProfile(string $key): array
    {
        array_key_exists($key, $this->profiles) || throw new InvalidArgumentException(sprintf(
            'The profile with key "%s" does not exist.',
            $key
        ));

        return $this->profiles[$key];
    }

    /**
     * @param array{extensions: array<string, mixed>, ...} $profile
     */
    private function createExtensions(array $profile): AuthenticationExtensions
    {
        return AuthenticationExtensions::create(
            array_map(
                AuthenticationExtension::create(...),
                array_keys($profile['extensions']),
                $profile['extensions']
            )
        );
    }

    /**
     * @param array{authenticator_selection_criteria: array{authenticator_attachment: ?string, user_verification: ?string, resident_key: ?string}} $profile
     */
    private function createAuthenticatorSelectionCriteria(array $profile): AuthenticatorSelectionCriteria
    {
        return AuthenticatorSelectionCriteria::create(
            $profile['authenticator_selection_criteria']['authenticator_attachment'],
            $profile['authenticator_selection_criteria']['user_verification'] ?? AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
            $profile['authenticator_selection_criteria']['resident_key'],
        );
    }

    /**
     * The deprecated `webauthn.creation_profiles.*.rp.name` node is passed as is. When it is omitted, the entity keeps
     * an empty name and PublicKeyCredentialRpEntityDenormalizer defaults it to the Relying Party ID, so a profile that
     * dropped the deprecated node no longer triggers the deprecation of the entity itself.
     *
     * @param array{rp: array{name: string, id: ?string}} $profile
     */
    private function createRpEntity(array $profile): PublicKeyCredentialRpEntity
    {
        return PublicKeyCredentialRpEntity::create($profile['rp']['name'], $profile['rp']['id']);
    }

    /**
     * @param array{public_key_credential_parameters: list<int>} $profile
     *
     * @return PublicKeyCredentialParameters[]
     */
    private function createCredentialParameters(array $profile): array
    {
        $callback = static fn (int $alg): PublicKeyCredentialParameters => PublicKeyCredentialParameters::create(
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            $alg
        );

        return array_map($callback, $profile['public_key_credential_parameters']);
    }
}
