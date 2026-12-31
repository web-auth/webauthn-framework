<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Service;

use function array_slice;
use const E_USER_DEPRECATED;
use function in_array;
use const JSON_THROW_ON_ERROR;
use LogicException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use RuntimeException;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\Serializer;
use Symfony\Component\Uid\Uuid;
use Symfony\Component\Validator\Validation;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Policy\ClientOverrideRule;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SpcOptionsStorage;
use Webauthn\Bundle\Service\AbstractWebauthnOptionsBuilder;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\Exception\InvalidDataException;
use Webauthn\FakeCredentialGenerator;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcPaymentInput;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\FixedUserEntityGuesser;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\InMemoryCredentialRepository;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\InMemoryOptionsStorage;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\KeyPreservingCredentialRepository;
use Webauthn\Tests\CredentialListFixture;
use Webauthn\Tests\SpcCeremonyFixture as SpcFixture;
use Webauthn\Tests\SpcFixtureSet;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * @internal
 */
final class WebauthnOptionsResponseTest extends TestCase
{
    #[Test]
    public function forCreationProducesOptionsWithSensibleDefaultsAndStoresThem(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $response = $this->helper(storage: $storage)
            ->forCreation('example.com', $userEntity)
            ->build($this->jsonRequest());

        $stored = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertInstanceOf(PublicKeyCredentialCreationOptions::class, $stored);
        static::assertSame('example.com', $stored->rp->id);
        static::assertSame('user-handle', $stored->user->id);
        static::assertNotEmpty($stored->pubKeyCredParams, 'A baseline algorithm list is set by default.');
        static::assertSame('public-key', $stored->pubKeyCredParams[0]->type);

        $payload = json_decode($response->getContent() ?: '', true, flags: JSON_THROW_ON_ERROR);
        static::assertSame('example.com', $payload['rp']['id']);
    }

    /**
     * The Relying Party entity carries no name since 6.0.0, and the serialized options write the RP ID in its place.
     * Building the options raises no deprecation, and the serialized `rp` keeps its `name` member.
     */
    #[Test]
    public function forCreationWithoutAnRpNameTriggersNoDeprecation(): void
    {
        // Given
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $builder = $this->helper()
            ->forCreation('example.com', $userEntity);

        // When
        $deprecations = [];
        set_error_handler(static function (int $type, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $response = $builder->build($this->jsonRequest());
        } finally {
            restore_error_handler();
        }

        // Then
        static::assertSame([], $deprecations);
        $payload = json_decode($response->getContent() ?: '', true, flags: JSON_THROW_ON_ERROR);
        static::assertSame([
            'id' => 'example.com',
            'name' => 'example.com',
        ], $payload['rp']);
    }

    #[Test]
    public function forCreationAcceptsAGuesserResolvedAtBuildTime(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $this->helper(storage: $storage)
            ->forCreation('example.com', new FixedUserEntityGuesser($userEntity))
            ->build($this->jsonRequest());

        static::assertSame('user-handle', $storage->last()->getPublicKeyCredentialOptions()->user->id);
    }

    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     */
    #[Test]
    #[DataProviderExternal(CredentialListFixture::class, 'lists')]
    public function forCreationStoresAndSerializesAnOrderedExclusionList(array $credentials): void
    {
        $storage = new InMemoryOptionsStorage();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new KeyPreservingCredentialRepository($credentials, $user->id);
        static::assertSame(array_keys($credentials), array_keys($repository->findAllForUserEntity($user)));

        $response = $this->helper(storage: $storage, repository: $repository)
            ->forCreation('example.com', $user)
            ->build($this->jsonRequest());

        $options = self::storedCreationOptions($storage);
        static::assertTrue(array_is_list($options->excludeCredentials));
        static::assertEquals(array_values($credentials), $options->excludeCredentials);
        $payload = json_decode($response->getContent() ?: '', flags: JSON_THROW_ON_ERROR);
        static::assertIsArray($payload->excludeCredentials);
        static::assertSame(
            CredentialListFixture::serializedDescriptors($credentials),
            array_map(get_object_vars(...), $payload->excludeCredentials),
        );
    }

    #[Test]
    public function forCreationHidesExclusionsWithoutQueryingTheCredentialRepository(): void
    {
        $storage = new InMemoryOptionsStorage();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');

        $response = $this->helper(storage: $storage, repository: $repository)
            ->forCreation('example.com', $user)
            ->withHideExistingCredentials()
            ->build($this->jsonRequest());

        static::assertSame([], self::storedCreationOptions($storage)->excludeCredentials);
        $payload = json_decode($response->getContent() ?: '', flags: JSON_THROW_ON_ERROR);
        static::assertSame([], $payload->excludeCredentials);
    }

    #[Test]
    public function forCreationOverridesAreIgnoredUntilTheClientOverridePolicyIsAttached(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $this->helper(storage: $storage)
            ->forCreation('example.com', $userEntity)
            ->withAttestation(PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE)
            ->build($this->jsonRequest(json_encode([
                'attestation' => PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            ], JSON_THROW_ON_ERROR)));

        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $storage->last()
                ->getPublicKeyCredentialOptions()
                ->attestation,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function conveyancesOtherThanEnterprise(): iterable
    {
        yield 'none' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE];
        yield 'indirect' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT];
        yield 'direct' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT];
    }

    #[Test]
    #[DataProvider('conveyancesOtherThanEnterprise')]
    public function forCreationKeepsTheEnterpriseConveyanceWhateverTheClientAsksFor(string $requestedConveyance): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $this->helper($storage)
            ->forCreation('example.com', $userEntity)
            ->withAttestation(PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE)
            ->withClientOverrides(new ClientOverridePolicy([
                'attestation_conveyance' => ClientOverrideRule::any(),
            ]))
            ->build($this->jsonRequest(json_encode([
                'attestation' => $requestedConveyance,
            ], JSON_THROW_ON_ERROR)));

        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
            $storage->last()
                ->getPublicKeyCredentialOptions()
                ->attestation,
        );
    }

    #[Test]
    public function forCreationWithClientOverridesAppliesAllowedFields(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $this->helper(storage: $storage)
            ->forCreation('example.com', $userEntity)
            ->withAttestation(PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE)
            ->withClientOverrides(new ClientOverridePolicy([
                'attestation_conveyance' => [
                    'enabled' => true,
                    'allowed_values' => [
                        PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                        PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
                    ],
                ],
            ]))
            ->build($this->jsonRequest(json_encode([
                'attestation' => PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            ], JSON_THROW_ON_ERROR)));

        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            $storage->last()
                ->getPublicKeyCredentialOptions()
                ->attestation,
        );
    }

    /**
     * @return iterable<string, array{string, ?string, string, ?string}>
     */
    public static function creationRequestsOverridingOneMember(): iterable
    {
        yield 'authenticator attachment' => [
            '{"authenticatorAttachment": "cross-platform"}',
            AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
        ];
        yield 'resident key' => [
            '{"residentKey": "discouraged"}',
            AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_PLATFORM,
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_DISCOURAGED,
        ];
        yield 'user verification, not overridable' => [
            '{"userVerification": "discouraged"}',
            AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_PLATFORM,
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
        ];
    }

    /**
     * Overriding one member of the authenticator selection criteria must not reset the others: before the fix, the
     * criteria were rebuilt from the client values alone and user verification fell back to "preferred"
     * (GHSA-2989-5cjp-qc2p).
     */
    #[Test]
    #[DataProvider('creationRequestsOverridingOneMember')]
    public function forCreationClientOverridesOnlyChangeTheMembersTheyCarry(
        string $body,
        ?string $expectedAuthenticatorAttachment,
        string $expectedUserVerification,
        ?string $expectedResidentKey,
    ): void {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'))
            ->withAuthenticatorSelectionCriteria(self::serverCriteria())
            ->withClientOverrides(new ClientOverridePolicy([
                'authenticator_attachment' => [
                    'enabled' => true,
                ],
                'resident_key' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest($body));

        $criteria = self::storedCreationOptions($storage)->authenticatorSelection;
        static::assertNotNull($criteria);
        static::assertSame($expectedAuthenticatorAttachment, $criteria->authenticatorAttachment);
        static::assertSame($expectedUserVerification, $criteria->userVerification);
        static::assertSame($expectedResidentKey, $criteria->residentKey);
    }

    #[Test]
    public function forCreationAppliesAnAllowedUserVerificationOverride(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'))
            ->withAuthenticatorSelectionCriteria(self::serverCriteria())
            ->withClientOverrides(new ClientOverridePolicy([
                'user_verification' => [
                    'enabled' => true,
                    'allowed_values' => [
                        AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                        AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
                    ],
                ],
            ]))
            ->build($this->jsonRequest('{"userVerification": "preferred"}'));

        $criteria = self::storedCreationOptions($storage)->authenticatorSelection;
        static::assertNotNull($criteria);
        static::assertSame(AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_PLATFORM, $criteria->authenticatorAttachment);
        static::assertSame(AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED, $criteria->userVerification);
        static::assertSame(AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED, $criteria->residentKey);
    }

    #[Test]
    public function forCreationKeepsTheServerCriteriaWhenTheClientChangesNoMember(): void
    {
        $storage = new InMemoryOptionsStorage();
        $serverCriteria = self::serverCriteria();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'))
            ->withAuthenticatorSelectionCriteria($serverCriteria)
            ->withClientOverrides(new ClientOverridePolicy([
                'authenticator_attachment' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"userVerification": "discouraged", "authenticatorAttachment": "platform"}'));

        static::assertSame($serverCriteria, self::storedCreationOptions($storage)->authenticatorSelection);
    }

    #[Test]
    public function forCreationWithoutServerCriteriaSetsNoneWhenTheClientChangesNoMember(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'))
            ->withClientOverrides(new ClientOverridePolicy([
                'authenticator_attachment' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"residentKey": "required"}'));

        static::assertNull(self::storedCreationOptions($storage)->authenticatorSelection);
    }

    #[Test]
    public function forCreationWithoutServerCriteriaStartsFromTheWebauthnDefaults(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'))
            ->withClientOverrides(new ClientOverridePolicy([
                'authenticator_attachment' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"authenticatorAttachment": "platform"}'));

        $criteria = self::storedCreationOptions($storage)->authenticatorSelection;
        static::assertNotNull($criteria);
        static::assertSame(AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_PLATFORM, $criteria->authenticatorAttachment);
        static::assertSame(AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED, $criteria->userVerification);
        static::assertNull($criteria->residentKey);
    }

    #[Test]
    public function forRequestUserlessProducesEmptyAllowCredentials(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper(storage: $storage)
            ->forRequest('example.com')
            ->build($this->jsonRequest());

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertInstanceOf(PublicKeyCredentialRequestOptions::class, $options);
        static::assertSame('example.com', $options->rpId);
        static::assertSame([], $options->allowCredentials);
    }

    #[Test]
    public function forRequestDerivesAllowCredentialsFromTheRepositoryWhenAUserIsPassed(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new InMemoryCredentialRepository([$this->record('cred-A'), $this->record('cred-B')]);

        $this->helper(storage: $storage, repository: $repository)
            ->forRequest('example.com')
            ->withUser($userEntity)
            ->build($this->jsonRequest());

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertCount(2, $options->allowCredentials);
        static::assertSame('cred-A', $options->allowCredentials[0]->id);
    }

    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     */
    #[Test]
    #[DataProviderExternal(CredentialListFixture::class, 'lists')]
    public function forRequestStoresAndSerializesAnOrderedAllowlist(array $credentials): void
    {
        $storage = new InMemoryOptionsStorage();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new KeyPreservingCredentialRepository($credentials, $user->id);
        static::assertSame(array_keys($credentials), array_keys($repository->findAllForUserEntity($user)));

        $response = $this->helper(storage: $storage, repository: $repository)
            ->forRequest('example.com')
            ->withUser($user)
            ->withFakeCredentialGenerator(null)
            ->build($this->jsonRequest());

        $options = $storage->last()->getPublicKeyCredentialOptions();
        static::assertInstanceOf(PublicKeyCredentialRequestOptions::class, $options);
        static::assertTrue(array_is_list($options->allowCredentials));
        static::assertEquals(array_values($credentials), $options->allowCredentials);
        $payload = json_decode($response->getContent() ?: '', flags: JSON_THROW_ON_ERROR);
        static::assertIsArray($payload->allowCredentials);
        static::assertSame(
            CredentialListFixture::serializedDescriptors($credentials),
            array_map(get_object_vars(...), $payload->allowCredentials),
        );
    }

    #[Test]
    public function forRequestAcceptsAGuesserAndDerivesTheDescriptorListAtBuildTime(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new InMemoryCredentialRepository([$this->record('cred-A')]);

        $this->helper(storage: $storage, repository: $repository)
            ->forRequest('example.com')
            ->withUser(new FixedUserEntityGuesser($userEntity))
            ->build($this->jsonRequest());

        static::assertCount(1, $storage->last()->getPublicKeyCredentialOptions()->allowCredentials);
    }

    #[Test]
    public function forRequestExplicitAllowCredentialsBypassesTheRepository(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');

        $this->helper(storage: $storage, repository: $repository)
            ->forRequest('example.com')
            ->withUser($userEntity)
            ->withAllowCredentials([PublicKeyCredentialDescriptor::create('public-key', 'explicit-cred')])
            ->build($this->jsonRequest());

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertCount(1, $options->allowCredentials);
        static::assertSame('explicit-cred', $options->allowCredentials[0]->id);
    }

    #[Test]
    public function forRequestUiModeAndAttestationFormatsAndHintsAreCarriedThrough(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper(storage: $storage)
            ->forRequest('example.com')
            ->withUiMode(PublicKeyCredentialRequestOptions::UI_MODE_IMMEDIATE)
            ->withAttestation(PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT)
            ->withAttestationFormats(['packed', 'tpm'])
            ->withHints(['client-device', 'hybrid'])
            ->build($this->jsonRequest());

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertInstanceOf(PublicKeyCredentialRequestOptions::class, $options);
        static::assertSame(PublicKeyCredentialRequestOptions::UI_MODE_IMMEDIATE, $options->uiMode);
        static::assertSame(['packed', 'tpm'], $options->attestationFormats);
        static::assertSame(['client-device', 'hybrid'], $options->hints);
    }

    #[Test]
    public function forRequestWithClientOverridesAppliesAllowedUserVerification(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper(storage: $storage)
            ->forRequest('example.com')
            ->withUserVerification(AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED)
            ->withClientOverrides(new ClientOverridePolicy([
                'user_verification' => [
                    'enabled' => true,
                    'allowed_values' => [
                        AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
                        AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                    ],
                ],
            ]))
            ->build($this->jsonRequest(json_encode([
                'userVerification' => AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            ], JSON_THROW_ON_ERROR)));

        static::assertSame(
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            $storage->last()
                ->getPublicKeyCredentialOptions()
                ->userVerification,
        );
    }

    #[Test]
    public function forRequestKeepsTheServerExtensionsWhenTheClientSendsEmptyExtensions(): void
    {
        $storage = new InMemoryOptionsStorage();
        $payment = AuthenticationExtension::create('payment', [
            'isPayment' => true,
            'rpId' => 'example.com',
        ]);

        $this->helper($storage)
            ->forRequest('example.com')
            ->withExtensions([$payment])
            ->withClientOverrides(new ClientOverridePolicy([
                'extensions' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"extensions": {}}'));

        $extensions = $storage->last()
            ->getPublicKeyCredentialOptions()
            ->extensions;
        static::assertTrue($extensions->has('payment'));
        static::assertSame($payment->value, $extensions->get('payment')->value);
    }

    #[Test]
    public function forRequestLetsTheClientAddExtensionsToThoseOfTheServer(): void
    {
        $storage = new InMemoryOptionsStorage();
        $payment = AuthenticationExtension::create('payment', [
            'isPayment' => true,
            'rpId' => 'example.com',
        ]);

        $this->helper($storage)
            ->forRequest('example.com')
            ->withExtensions([$payment])
            ->withClientOverrides(new ClientOverridePolicy([
                'extensions' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"extensions": {"payment": {"isPayment": false}, "uvm": true}}'));

        $extensions = $storage->last()
            ->getPublicKeyCredentialOptions()
            ->extensions;
        static::assertSame($payment->value, $extensions->get('payment')->value);
        static::assertTrue($extensions->get('uvm')->value);
    }

    #[Test]
    public function forCreationLetsTheClientAddExtensionsButNotReplaceTheServerOnes(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'h', 'Alice'))
            ->withExtensions([AuthenticationExtension::create('credProps', true)])
            ->withClientOverrides(new ClientOverridePolicy([
                'extensions' => [
                    'enabled' => true,
                ],
            ]))
            ->build($this->jsonRequest('{"extensions": {"credProps": false, "uvm": true}}'));

        $extensions = self::storedCreationOptions($storage)->extensions;
        static::assertTrue($extensions->get('credProps')->value);
        static::assertTrue($extensions->get('uvm')->value);
    }

    #[Test]
    public function forRequestOnlyAddsTheClientExtensionsTheRuleAccepts(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forRequest('example.com')
            ->withClientOverrides(ClientOverridePolicy::fromRules(
                extensions: ClientOverrideRule::restrictTo(['uvm']),
            ))
            ->build($this->jsonRequest('{"extensions": {"credBlob": true, "uvm": true}}'));

        $extensions = $storage->last()
            ->getPublicKeyCredentialOptions()
            ->extensions;
        static::assertSame(['uvm'], array_keys($extensions->extensions));
    }

    #[Test]
    public function forCreationOnlyAddsTheClientExtensionsTheRuleAccepts(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'handle', 'Alice'))
            ->withClientOverrides(ClientOverridePolicy::fromRules(
                extensions: ClientOverrideRule::restrictTo(['credProps']),
            ))
            ->build($this->jsonRequest('{"extensions": {"credBlob": "AQID", "credProps": true}}'));

        static::assertSame(['credProps'], array_keys(self::storedCreationOptions($storage)->extensions->extensions));
    }

    #[Test]
    public function forRequestDoesNotLetTheClientTurnTheCeremonyIntoAPayment(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forRequest('example.com')
            ->withClientOverrides(ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::any()))
            ->build($this->jsonRequest('{"extensions": {"payment": {"isPayment": true}, "uvm": true}}'));

        $extensions = $storage->last()
            ->getPublicKeyCredentialOptions()
            ->extensions;
        static::assertSame(['uvm'], array_keys($extensions->extensions));
    }

    #[Test]
    public function builderSettersReturnClonesAndDoNotMutateTheReceiver(): void
    {
        $base = $this->helper()
            ->forCreation('example.com', PublicKeyCredentialUserEntity::create('alice', 'h', 'Alice'));

        $derived = $base->withAttestation(PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT);

        static::assertNotSame($base, $derived);
    }

    #[Test]
    public function forRequestUsesTheFakeCredentialGeneratorWhenAUsernameDoesNotResolveToAUser(): void
    {
        $storage = new InMemoryOptionsStorage();
        $fakeDescriptor = PublicKeyCredentialDescriptor::create('public-key', 'fake-cred');
        $generator = new class($fakeDescriptor) implements FakeCredentialGenerator {
            public function __construct(
                private readonly PublicKeyCredentialDescriptor $descriptor,
            ) {
            }

            public function generate(Request $request, string $username): array
            {
                return [$this->descriptor];
            }
        };

        $this->helper(storage: $storage, fakeCredentialGenerator: $generator)
            ->forRequest('example.com')
            ->build($this->jsonRequest(json_encode([
                'username' => 'unknown-user',
            ], JSON_THROW_ON_ERROR)));

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertCount(1, $options->allowCredentials);
        static::assertSame('fake-cred', $options->allowCredentials[0]->id);
    }

    #[Test]
    public function forRequestProducesEmptyAllowCredentialsWhenTheBodyIsUserlessEvenIfAFakerIsActive(): void
    {
        $storage = new InMemoryOptionsStorage();
        $generator = new class() implements FakeCredentialGenerator {
            public function generate(Request $request, string $username): array
            {
                throw new RuntimeException('The fake generator MUST NOT be invoked when no username is posted.');
            }
        };

        $this->helper(storage: $storage, fakeCredentialGenerator: $generator)
            ->forRequest('example.com')
            ->build($this->jsonRequest('{}'));

        static::assertSame([], $storage->last()->getPublicKeyCredentialOptions()->allowCredentials);
    }

    #[Test]
    public function withFakeCredentialGeneratorNullOptsOutOfTheAntiEnumerationProtection(): void
    {
        $storage = new InMemoryOptionsStorage();
        $generator = new class() implements FakeCredentialGenerator {
            public function generate(Request $request, string $username): array
            {
                throw new RuntimeException('The fake generator MUST NOT be invoked once opted out.');
            }
        };

        $this->helper(storage: $storage, fakeCredentialGenerator: $generator)
            ->forRequest('example.com')
            ->withFakeCredentialGenerator(null)
            ->build($this->jsonRequest(json_encode([
                'username' => 'unknown-user',
            ], JSON_THROW_ON_ERROR)));

        static::assertSame([], $storage->last()->getPublicKeyCredentialOptions()->allowCredentials);
    }

    /**
     * Security non-regression for GHSA-pm4w-cq4x-rv8q: a user without any registered credential got an empty
     * allowCredentials list while an unknown username got fake credentials, which revealed that the account exists.
     */
    #[Test]
    public function forRequestUsesTheFakeCredentialGeneratorWhenTheResolvedUserHasNoCredential(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $generator = new class() implements FakeCredentialGenerator {
            public function generate(Request $request, string $username): array
            {
                return [PublicKeyCredentialDescriptor::create('public-key', 'fake-cred-for-' . $username)];
            }
        };

        $this->helper($storage, new InMemoryCredentialRepository(), $generator)
            ->forRequest('example.com')
            ->withUser($userEntity)
            ->build($this->jsonRequest(json_encode([
                'username' => 'alice',
            ], JSON_THROW_ON_ERROR)));

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertCount(1, $options->allowCredentials);
        static::assertSame('fake-cred-for-alice', $options->allowCredentials[0]->id);
    }

    #[Test]
    public function forRequestKeepsTheCredentialsOfTheResolvedUserEvenIfAFakerIsActive(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $generator = new class() implements FakeCredentialGenerator {
            public function generate(Request $request, string $username): array
            {
                throw new RuntimeException('The fake generator MUST NOT be invoked for a user with credentials.');
            }
        };

        $this->helper($storage, new InMemoryCredentialRepository([$this->record('cred-A')]), $generator)
            ->forRequest('example.com')
            ->withUser($userEntity)
            ->build($this->jsonRequest(json_encode([
                'username' => 'alice',
            ], JSON_THROW_ON_ERROR)));

        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertCount(1, $options->allowCredentials);
        static::assertSame('cred-A', $options->allowCredentials[0]->id);
    }

    /**
     * @return iterable<string, array{?PublicKeyCredentialUserEntity}>
     */
    public static function usersForDisabledCredentialDerivation(): iterable
    {
        yield 'unknown username' => [null];
        yield 'known user' => [PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice')];
    }

    #[Test]
    #[DataProvider('usersForDisabledCredentialDerivation')]
    public function forRequestProducesEmptyAllowCredentialsWhenDerivationIsDisabledEvenIfAFakerIsActive(
        ?PublicKeyCredentialUserEntity $user
    ): void {
        $storage = new InMemoryOptionsStorage();
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');
        $generator = new class() implements FakeCredentialGenerator {
            public function generate(Request $request, string $username): array
            {
                throw new RuntimeException('The fake generator MUST NOT be invoked when derivation is disabled.');
            }
        };

        $builder = $this->helper($storage, $repository, $generator)
            ->forRequest('example.com')
            ->withDeriveAllowCredentialsFromUser(false);
        if ($user !== null) {
            $builder = $builder->withUser($user);
        }

        $builder->build($this->jsonRequest(json_encode([
            'username' => $user?->name ?? 'unknown-user',
        ], JSON_THROW_ON_ERROR)));

        static::assertSame([], $storage->last()->getPublicKeyCredentialOptions()->allowCredentials);
    }

    #[Test]
    public function theOriginTheCeremonyIsStartedOnIsStoredAlongsideTheOptions(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $request = new Request(content: '{}', server: [
            'CONTENT_TYPE' => 'application/json',
            'HTTPS' => 'on',
            'HTTP_HOST' => 'portal.example.com',
        ]);

        $this->helper(storage: $storage)
            ->forCreation('example.com', $userEntity)
            ->build($request);

        static::assertSame('https://portal.example.com', $storage->last()->getCeremonyOrigin());
    }

    #[Test]
    public function theStoredOptionsAreBoundToTheScopeOfTheHelpersByDefault(): void
    {
        $storage = new InMemoryOptionsStorage();

        $this->helper($storage)
            ->forRequest('example.com')
            ->build($this->jsonRequest());

        $item = $storage->last();
        static::assertSame(AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE, $item->getScope());
        static::assertTrue($item->isRedeemableBy(AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE));
        static::assertFalse($item->isRedeemableBy('firewall.main'));
        static::assertFalse($item->isRedeemableBy('controllers.request.default'));
    }

    #[Test]
    public function withScopeBindsTheStoredOptionsToTheGivenScope(): void
    {
        $storage = new InMemoryOptionsStorage();
        $userEntity = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');

        $this->helper($storage)
            ->forCreation('example.com', $userEntity)
            ->withScope('step_up')
            ->build($this->jsonRequest());

        static::assertSame('step_up', $storage->last()->getScope());
    }

    #[Test]
    public function withScopeRefusesAnEmptyScope(): void
    {
        $this->expectException(LogicException::class);

        $this->helper()
            ->forRequest('example.com')
            ->withScope('');
    }

    #[Test]
    #[DataProvider('spcDeadlines')]
    public function spcBuildersUseTheSuppliedClockBeforeStoring(bool $creation, int $seconds): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $clock = new MockClock('@' . ($context->expiresAt + $seconds));
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects($seconds < 0 ? static::once() : static::never())->method('store');
        $helper = $this->helper(storage: $storage, clock: $clock);
        $builder = $creation
            ? $helper->forCreation(SpcFixture::RP_ID, $fixture->registrationOptions()->user)
                ->withAuthenticatorSelectionCriteria(self::serverCriteria())
                ->withExtensions([PaymentExtension::register()])
            : $helper->forRequest(SpcFixture::RP_ID)
                ->withUserVerification('required')
                ->withAllowCredentials([$fixture->record()->getPublicKeyCredentialDescriptor()])
                ->withExtensions([SpcPaymentInput::fromArray(SpcFixture::terms($context))->toExtension()]);

        if ($seconds >= 0) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
            $this->expectExceptionMessage('The issued SPC ceremony has expired.');
        }
        $response = $builder->withScope('spc')->withSpc($context)->build($this->jsonRequest());
        static::assertSame(200, $response->getStatusCode());
    }

    public static function spcDeadlines(): iterable
    {
        foreach ([
            'creation' => true,
            'payment' => false,
        ] as $name => $creation) {
            yield $name . ' before' => [$creation, -1];
            yield $name . ' at' => [$creation, 0];
            yield $name . ' after' => [$creation, 1];
        }
    }

    #[Test]
    #[DataProvider('spcInventories')]
    public function spcCreationKeepsTheCompleteInventoryAsAJsonArray(int $count, ?bool $hide): void
    {
        $fixture = new SpcFixture(handle: "account\0\xff");
        $account = $fixture->registrationOptions()->user;
        $context = SpcFixture::context();
        $records = [];
        $expected = [];
        foreach (array_slice(["first\0\xff", "second\xff\0"], 0, $count) as $index => $id) {
            $record = (new SpcFixture($id, $account->id))->record();
            $record->rpId = $index === 0 ? null : SpcFixture::RP_ID;
            $records['source_' . $index] = $record;
            $expected[] = $id;
        }
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::once())->method('findAllForUserEntity')->with($account)->willReturn($records);
        $storage = new InMemoryOptionsStorage();
        $builder = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK))
            ->forCreation(SpcFixture::RP_ID, $account);
        $spc = $builder->withSpc($context)->withScope('spc-enrollment')->withCredentialRepository($repository)
            ->withAuthenticatorSelectionCriteria(self::serverCriteria())
            ->withAttestation('direct')->withMediation('conditional')
            ->withExtensions($count === 0 ? [PaymentExtension::register()] : [PaymentExtension::register([
                PublicKeyCredentialParameters::createPk(-7),
            ])]);
        if ($hide !== null) {
            $spc = $spc->withHideExistingCredentials($hide);
        }

        $json = json_decode((string) $spc->build($this->jsonRequest())->getContent(), flags: JSON_THROW_ON_ERROR);
        $item = $storage->last();
        static::assertSame($context, $item->getSpcContext());
        static::assertSame('spc-enrollment', $item->getScope());
        static::assertSame('conditional', self::storedCreationOptions($storage)->mediation);
        static::assertObjectNotHasProperty('mediation', $json);
        static::assertSame('direct', $json->attestation);
        static::assertTrue($json->extensions->payment->isPayment);
        if ($count === 0) {
            static::assertObjectNotHasProperty('browserBoundPubKeyCredParams', $json->extensions->payment);
        } else {
            static::assertSame(-7, $json->extensions->payment->browserBoundPubKeyCredParams[0]->alg);
        }
        static::assertIsArray($json->excludeCredentials);
        static::assertSame($expected, array_column(self::storedCreationOptions($storage)->excludeCredentials, 'id'));
        static::assertSame(array_fill(0, $count, 'public-key'), array_column($json->excludeCredentials, 'type'));
        static::assertSame($expected, array_map(Base64UrlSafe::decodeNoPadding(...), array_column($json->excludeCredentials, 'id')));

        $builder->withHideExistingCredentials()->build($this->jsonRequest());
        static::assertNull($storage->last()->getSpcContext());
        static::assertSame([], self::storedCreationOptions($storage)->excludeCredentials);
    }

    public static function spcInventories(): iterable
    {
        yield 'empty dedicated RP' => [0, null];
        yield 'one scoped legacy record' => [1, false];
        yield 'mixed account inventory' => [2, null];
    }

    #[Test]
    #[DataProvider('creationExclusionLimits')]
    public function appliesTheChromeExclusionLimitOnlyToSpcCreation(int $count, bool $spc, bool $accept): void
    {
        $fixture = new SpcFixture();
        $account = $fixture->registrationOptions()->user;
        $record = $fixture->record();
        $records = array_map(static function (int $index) use ($record): CredentialRecord {
            $copy = clone $record;
            $copy->publicKeyCredentialId = pack('n', $index);

            return $copy;
        }, range(1, $count));
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::once())->method('findAllForUserEntity')->with($account)->willReturn($records);
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects($accept ? static::once() : static::never())->method('store');
        $builder = $this->helper(storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK))
            ->forCreation(SpcFixture::RP_ID, $account);
        if ($spc) {
            $builder = $builder->withSpc(SpcFixture::context())->withScope('spc-enrollment')
                ->withAuthenticatorSelectionCriteria(self::serverCriteria())->withExtensions([PaymentExtension::register()]);
        }
        if (! $accept) {
            $this->expectException(InvalidDataException::class);
            $this->expectExceptionMessage('Chrome supports at most 64 excluded credentials for SPC registration.');
        }

        $response = $builder->build($this->jsonRequest());
        $json = json_decode((string) $response->getContent(), flags: JSON_THROW_ON_ERROR);
        static::assertSame(
            array_column($records, 'publicKeyCredentialId'),
            array_map(Base64UrlSafe::decodeNoPadding(...), array_column($json->excludeCredentials, 'id')),
        );
    }

    public static function creationExclusionLimits(): iterable
    {
        yield 'SPC at the limit' => [64, true, true];
        yield 'SPC over the limit' => [65, true, false];
        yield 'ordinary WebAuthn over the SPC limit' => [65, false, true];
    }

    #[Test]
    #[DataProvider('invalidSpcInventories')]
    public function spcCreationRefusesInvalidOrIncompleteInventory(string $failure): void
    {
        $fixture = new SpcFixture();
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        if ($failure === 'repository failure') {
            $repository->expects(static::once())->method('findAllForUserEntity')->willThrowException(new RuntimeException('Partial inventory'));
            $this->expectException(RuntimeException::class);
        } else {
            $record = $failure === 'descriptor differs'
                ? new class($fixture->credentialId, $fixture->handle) extends CredentialRecord {
                    public function __construct(
                        string $id,
                        string $handle
                    ) {
                        parent::__construct(
                            $id,
                            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                            [],
                            'none',
                            EmptyTrustPath::create(),
                            Uuid::v4(),
                            'key',
                            $handle,
                            0,
                        );
                    }

                    public function getPublicKeyCredentialDescriptor(): PublicKeyCredentialDescriptor
                    {
                        return PublicKeyCredentialDescriptor::create(PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY, 'different');
                    }
                }
            : $fixture->record();
            match ($failure) {
                'different RP' => $record->rpId = 'other.example.test',
                'different user' => [$record->rpId, $record->userHandle] = [null, "wrong\0\xff"],
                'wrong type' => $record->type = 'other',
                'empty ID' => $record->publicKeyCredentialId = '',
                default => null,
            };
            $repository->expects(static::once())->method('findAllForUserEntity')->willReturn([
                $fixture->record(),
                $failure === 'not a record' ? null : $record,
            ]);
            $this->expectException(InvalidDataException::class);
        }

        $this->helper(storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK))
            ->forCreation(SpcFixture::RP_ID, $fixture->registrationOptions()->user)
            ->withSpc(SpcFixture::context())->withScope('spc-enrollment')
            ->withAuthenticatorSelectionCriteria(self::serverCriteria())->withExtensions([PaymentExtension::register()])
            ->build($this->jsonRequest());
    }

    public static function invalidSpcInventories(): iterable
    {
        foreach (['repository failure', 'not a record', 'different RP', 'different user', 'wrong type', 'empty ID', 'descriptor differs'] as $case) {
            yield $case => [$case];
        }
    }

    #[Test]
    #[DataProvider('spcHidingOrders')]
    public function spcCreationRejectsHidingInEitherSetterOrder(bool $markFirst): void
    {
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');
        $issuer = $this->helper(storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK));
        $builder = $issuer->forCreation(SpcFixture::RP_ID, PublicKeyCredentialUserEntity::create('user', 'opaque', 'User'))
            ->withScope('spc-enrollment');
        $context = SpcFixture::context();
        $configured = $markFirst
            ? $builder->withSpc($context)->withHideExistingCredentials()
            : $builder->withHideExistingCredentials()->withSpc($context);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SPC registration requires the existing credentials.');
        $configured->build($this->jsonRequest());
    }

    public static function spcHidingOrders(): iterable
    {
        yield 'mark then hide' => [true];
        yield 'hide then mark' => [false];
    }

    #[Test]
    public function spcPaymentUsesTheExactOptionsInTheSharedAssertionFixture(): void
    {
        ['payload' => $fixture] = (new SpcFixtureSet())->case('payment-assertion');
        $expected = $fixture->options;
        $context = new SpcContext(...(array) $fixture->context);
        $terms = json_decode(json_encode($expected->extensions->payment, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');
        $generator = $this->createMock(FakeCredentialGenerator::class);
        $generator->expects(static::never())->method('generate');
        $storage = new InMemoryOptionsStorage();
        $helper = $this->helper(storage: $storage, repository: $repository, fakeCredentialGenerator: $generator, clock: new MockClock($fixture->verificationTime));
        $response = $helper->forRequest($expected->rpId)->withScope('spc-payment')->withSpc($context)
            ->withUser(PublicKeyCredentialUserEntity::create('user', 'opaque', 'User'))
            ->withUserVerification($expected->userVerification)
            ->withAllowCredentials(array_map(
                static fn (object $descriptor): PublicKeyCredentialDescriptor => PublicKeyCredentialDescriptor::create(
                    $descriptor->type,
                    Base64UrlSafe::decodeNoPadding($descriptor->id),
                    $descriptor->transports ?? [],
                ),
                $expected->allowCredentials,
            ))
            ->withExtensions([SpcPaymentInput::fromArray($terms)->toExtension()])
            ->build($this->jsonRequest('{"username":"ignored","userVerification":"discouraged"}'));

        $json = json_decode((string) $response->getContent(), flags: JSON_THROW_ON_ERROR);
        static::assertObjectNotHasProperty('spcContext', $json);
        static::assertObjectNotHasProperty('scope', $json);
        static::assertSame($context, $storage->last()->getSpcContext());
        static::assertSame($storage->last()->getPublicKeyCredentialOptions()->challenge, Base64UrlSafe::decodeNoPadding($json->challenge));
        static::assertNotSame($expected->challenge, $json->challenge);

        $comparison = clone $json;
        $comparison->challenge = $expected->challenge;
        static::assertJsonStringEqualsJsonString(
            json_encode($expected, JSON_THROW_ON_ERROR),
            json_encode($comparison, JSON_THROW_ON_ERROR),
        );

        $payment = $comparison->extensions->payment;
        $expectedPaymentRequest = json_decode(json_encode($fixture->expectedPaymentRequest, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
        static::assertSame($expectedPaymentRequest, [
            'methodData' => [[
                'supportedMethods' => 'secure-payment-confirmation',
                'data' => [
                    'rpId' => $comparison->rpId,
                    'challenge' => bin2hex(Base64UrlSafe::decodeNoPadding($comparison->challenge)),
                    'credentialIds' => array_map(
                        static fn (object $descriptor): string => bin2hex(Base64UrlSafe::decodeNoPadding($descriptor->id)),
                        $comparison->allowCredentials,
                    ),
                    'payeeName' => $payment->payeeName,
                    'instrument' => (array) $payment->instrument,
                ],
            ]],
            'details' => [
                'total' => [
                    'label' => 'Total',
                    'amount' => (array) $payment->total,
                ],
            ],
        ]);
    }

    #[Test]
    #[DataProvider('invalidSpcPayments')]
    public function spcPaymentRejectsInvalidIssuanceBeforeStorage(string $case): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $terms = match ($case) {
            'wrong RP' => array_replace(SpcFixture::terms($context), [
                'rpId' => 'other.example.test',
            ]),
            'wrong top origin' => array_replace(SpcFixture::terms($context), [
                'topOrigin' => SpcFixture::MERCHANT,
            ]),
            default => SpcFixture::terms($context),
        };
        $builder = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK))->forRequest(SpcFixture::RP_ID)
            ->withSpc($context)->withUserVerification($case === 'missing UV' ? null : 'required')
            ->withExtensions($case === 'missing extension' ? [] : [SpcPaymentInput::fromArray($terms)->toExtension()]);
        if ($case !== 'default scope') {
            $builder = $builder->withScope('spc-payment');
        }
        if ($case !== 'implicit list') {
            $builder = $builder->withAllowCredentials($case === 'empty list' ? [] : [$fixture->record()->getPublicKeyCredentialDescriptor()]);
        }
        if ($case === 'client overrides') {
            $builder = $builder->withClientOverrides(new ClientOverridePolicy([]));
        }

        $this->expectException(in_array($case, ['default scope', 'implicit list', 'client overrides'], true)
            ? LogicException::class
            : AuthenticatorResponseVerificationException::class);
        $builder->build($this->jsonRequest());
    }

    #[Test]
    #[DataProvider('spcCeremonies')]
    public function spcIssuanceRequiresAStoreThatPreservesTheSpcItem(bool $registration): void
    {
        $storage = $this->createMock(OptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $helper = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK));
        $fixture = new SpcFixture();
        $builder = $registration
            ? $helper->forCreation(SpcFixture::RP_ID, $fixture->registrationOptions()->user)
            : $helper->forRequest(SpcFixture::RP_ID);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SPC requires an SPC-compatible options store.');
        $builder->withScope('spc')->withSpc(SpcFixture::context())->build($this->jsonRequest());
    }

    #[Test]
    public function spcIssuanceRejectsUnknownPaymentFieldsBeforeStorage(): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $terms = SpcFixture::terms($context) + [
            'isPayment' => true,
            'payeeOrigin' => SpcFixture::MERCHANT,
            'payee_name' => 'Example payee',
        ];
        unset($terms['payeeName']);
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('Unknown field in SPC payment input.');
        $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK))->forRequest(SpcFixture::RP_ID)
            ->withScope('spc-payment')->withSpc($context)->withUserVerification('required')
            ->withAllowCredentials([$fixture->record()->getPublicKeyCredentialDescriptor()])
            ->withExtensions([AuthenticationExtension::create('payment', $terms)])->build($this->jsonRequest());
    }

    public static function invalidSpcPayments(): iterable
    {
        foreach (['default scope', 'implicit list', 'client overrides', 'empty list', 'missing UV', 'missing extension', 'wrong RP', 'wrong top origin'] as $case) {
            yield $case => [$case];
        }
    }

    #[Test]
    #[DataProvider('invalidSpcRegistrations')]
    public function spcCreationRejectsInvalidIssuedOptions(string $case): void
    {
        $fixture = new SpcFixture();
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $context = $case === 'cross-origin conditional'
            ? SpcFixture::context(top: SpcFixture::MERCHANT, cross: true)
            : SpcFixture::context();
        $builder = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK))
            ->forCreation(SpcFixture::RP_ID, $fixture->registrationOptions()->user)
            ->withSpc($context)->withScope('spc-enrollment')->withAuthenticatorSelectionCriteria(self::serverCriteria())
            ->withExtensions([PaymentExtension::register()]);
        $builder = match ($case) {
            'no payment extension' => $builder->withExtensions([]),
            'AppID exclusion' => $builder->withExtensions([PaymentExtension::register(), AuthenticationExtension::create('appidExclude', 'https://legacy.example.test')]),
            'UV preferred' => $builder->withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria::create('platform', 'preferred', 'preferred')),
            'short challenge' => $builder->withChallengeLength(15),
            'long timeout' => $builder->withTimeout(3600001),
            'cross-origin conditional' => $builder->withMediation('conditional'),
        };

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $builder->build($this->jsonRequest());
    }

    public static function invalidSpcRegistrations(): iterable
    {
        foreach (['no payment extension', 'AppID exclusion', 'UV preferred', 'short challenge', 'long timeout', 'cross-origin conditional'] as $case) {
            yield $case => [$case];
        }
    }

    #[Test]
    #[DataProvider('spcCeremonies')]
    public function spcIssuanceRejectsAnUppercaseRpId(bool $registration): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $rpId = strtoupper(SpcFixture::RP_ID);
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $helper = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK));
        $builder = $registration
            ? $helper->forCreation($rpId, $fixture->registrationOptions()->user)
                ->withAuthenticatorSelectionCriteria(self::serverCriteria())->withExtensions([PaymentExtension::register()])
            : $helper->forRequest($rpId)->withUserVerification('required')
                ->withAllowCredentials([$fixture->record()->getPublicKeyCredentialDescriptor()])
                ->withExtensions([AuthenticationExtension::create('payment', array_replace(SpcFixture::terms($context), [
                    'isPayment' => true,
                    'rpId' => $rpId,
                ]))]);

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('The SPC RP ID must be a lowercase domain.');
        $builder->withSpc($context)->withScope('spc')->build($this->jsonRequest());
    }

    public static function spcCeremonies(): iterable
    {
        yield 'registration' => [true];
        yield 'payment' => [false];
    }

    #[Test]
    public function spcIssuanceRechecksTheDeadlineAfterTheInventoryLookup(): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $clock = new MockClock('@' . ($context->expiresAt - 1));
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::never())->method('store');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::once())->method('findAllForUserEntity')->willReturnCallback(static function () use ($clock): array {
            $clock->sleep(1);

            return [];
        });

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The issued SPC ceremony has expired.');
        $this->helper(storage: $storage, repository: $repository, clock: $clock)->forCreation(SpcFixture::RP_ID, $fixture->registrationOptions()->user)
            ->withScope('spc-enrollment')->withSpc($context)->withAuthenticatorSelectionCriteria(self::serverCriteria())
            ->withExtensions([PaymentExtension::register()])->build($this->jsonRequest());
    }

    #[Test]
    public function spcNormalizesPaymentTermsOnACopyOfTheExtensionContainer(): void
    {
        $context = SpcFixture::context();
        $fixture = new SpcFixture();
        $terms = SpcFixture::terms($context) + [
            'isPayment' => true,
        ];
        $terms['total']['currency'] = 'usd';
        $storage = new InMemoryOptionsStorage();
        $base = $this->helper(storage: $storage, clock: new MockClock(SpcFixture::CLOCK))->forRequest(SpcFixture::RP_ID)
            ->withUserVerification('required')->withExtensions([AuthenticationExtension::create('payment', $terms)])
            ->withAllowCredentials([$fixture->record()->getPublicKeyCredentialDescriptor()]);

        $base->withSpc($context)->withScope('spc-payment')->build($this->jsonRequest());
        static::assertSame('USD', $storage->last()->getPublicKeyCredentialOptions()->extensions->get('payment')->value['total']['currency']);
        $base->build($this->jsonRequest());
        static::assertNull($storage->last()->getSpcContext());
        static::assertSame('usd', $storage->last()->getPublicKeyCredentialOptions()->extensions->get('payment')->value['total']['currency']);
    }

    private function helper(
        ?OptionsStorage $storage = null,
        ?CredentialRecordRepositoryInterface $repository = null,
        ?FakeCredentialGenerator $fakeCredentialGenerator = null,
        ?ClockInterface $clock = null,
    ): WebauthnOptionsResponse {
        return new WebauthnOptionsResponse(
            $storage ?? new InMemoryOptionsStorage(),
            $this->serializer(),
            Validation::createValidator(),
            $repository ?? new InMemoryCredentialRepository(),
            $fakeCredentialGenerator,
            $clock,
        );
    }

    private static function serverCriteria(): AuthenticatorSelectionCriteria
    {
        return AuthenticatorSelectionCriteria::create(
            AuthenticatorSelectionCriteria::AUTHENTICATOR_ATTACHMENT_PLATFORM,
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED
        );
    }

    private static function storedCreationOptions(InMemoryOptionsStorage $storage): PublicKeyCredentialCreationOptions
    {
        $options = $storage->last()
            ->getPublicKeyCredentialOptions();
        static::assertInstanceOf(PublicKeyCredentialCreationOptions::class, $options);

        return $options;
    }

    private function serializer(): Serializer
    {
        $manager = AttestationStatementSupportManager::create();
        $manager->add(NoneAttestationStatementSupport::create());

        return (new WebauthnSerializerFactory($manager))->create();
    }

    private function jsonRequest(string $content = '{}'): Request
    {
        return new Request(content: $content, server: [
            'CONTENT_TYPE' => 'application/json',
        ]);
    }

    private function record(string $credentialId): CredentialRecord
    {
        return new CredentialRecord(
            publicKeyCredentialId: $credentialId,
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            transports: [],
            attestationType: AttestationStatement::TYPE_NONE,
            trustPath: EmptyTrustPath::create(),
            aaguid: Uuid::fromBinary(str_repeat("\0", 16)),
            credentialPublicKey: 'pub-key',
            userHandle: 'user-handle',
            counter: 0,
        );
    }
}
