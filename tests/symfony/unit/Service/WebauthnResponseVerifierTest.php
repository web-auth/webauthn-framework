<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Service;

use const JSON_THROW_ON_ERROR;
use LogicException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Uid\Uuid;
use Webauthn\AttestationStatement\AttestationObject;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorData;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SpcOptionsStorage;
use Webauthn\Bundle\Service\AbstractWebauthnOptionsBuilder;
use Webauthn\Bundle\Service\WebauthnAssertionVerifier;
use Webauthn\Bundle\Service\WebauthnAttestationVerifier;
use Webauthn\Bundle\Service\WebauthnResponseVerifier;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\HostTopOriginValidator;
use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\CollectedClientData;
use Webauthn\Counter\CounterChecker;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\Event\AuthenticatorAssertionResponseValidationSucceededEvent;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\MetadataService\CertificateChain\CertificateChainValidator;
use Webauthn\MetadataService\CertificateChain\PhpCertificateChainValidator;
use Webauthn\MetadataService\MetadataStatementRepository;
use Webauthn\MetadataService\StatusReportRepository;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\ConvertingCredentialRepository;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\InMemoryCredentialRepository;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\InMemoryOptionsStorage;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\LegacyConvertingCredentialRepository;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\SaveableInMemoryCredentialRepository;
use Webauthn\Tests\PackedAttestationFixture;
use Webauthn\Tests\SpcCeremonyFixture as SpcFixture;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * @internal
 */
#[AllowMockObjectsWithoutExpectations]
final class WebauthnResponseVerifierTest extends TestCase
{
    #[Test]
    public function forAttestationVerifiesAndPersistsTheCredentialRecordByDefault(): void
    {
        $rawId = 'cred-id';
        $publicKeyCredential = $this->fakeAttestationCredential($rawId);
        $repository = new SaveableInMemoryCredentialRepository();
        $storage = $this->storageWith($this->creationOptions());

        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::once())
            ->method('check')
            ->willReturn($this->record($rawId));

        $conditionalValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $conditionalValidator->expects(static::never())
            ->method('check');

        $verifier = $this->verifier(
            serializer: $this->serializerReturning($publicKeyCredential),
            storage: $storage,
            repository: $repository,
            attestationValidator: $standardValidator,
            conditionalAttestationValidator: $conditionalValidator,
        );

        $result = $verifier
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());

        static::assertSame($publicKeyCredential, $result->publicKeyCredential);
        static::assertNull($result->spc);
        static::assertTrue($repository->has($rawId), 'Credential should be persisted by default.');
    }

    #[Test]
    public function forAttestationDelegatesToConditionalValidatorWhenStoredOptionsRequestConditionalMediation(): void
    {
        $rawId = 'cred-id';
        $publicKeyCredential = $this->fakeAttestationCredential($rawId);
        $repository = new SaveableInMemoryCredentialRepository();
        $conditionalOptions = $this->creationOptions();
        $conditionalOptions->mediation = PublicKeyCredentialCreationOptions::MEDIATION_CONDITIONAL;
        $storage = $this->storageWith($conditionalOptions);

        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())->method('check');

        $conditionalValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $conditionalValidator->expects(static::once())
            ->method('check')
            ->willReturn($this->record($rawId));

        $this->verifier(
            serializer: $this->serializerReturning($publicKeyCredential),
            storage: $storage,
            repository: $repository,
            attestationValidator: $standardValidator,
            conditionalAttestationValidator: $conditionalValidator,
        )
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function forAttestationWithSaveCredentialFalseSkipsPersistence(): void
    {
        $rawId = 'cred-id';
        $repository = new SaveableInMemoryCredentialRepository();
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->method('check')
            ->willReturn($this->record($rawId));

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: $this->storageWith($this->creationOptions()),
            repository: $repository,
            attestationValidator: $standardValidator,
        )
            ->forAttestation('example.com')
            ->withSaveCredential(false)
            ->verify($this->jsonRequest());

        static::assertFalse($repository->has($rawId));
    }

    #[Test]
    public function forAttestationRejectsDuplicateCredentials(): void
    {
        $rawId = 'cred-id';
        $repository = new SaveableInMemoryCredentialRepository([$this->record($rawId)]);
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->method('check')
            ->willReturn($this->record($rawId));

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: $this->storageWith($this->creationOptions()),
            repository: $repository,
            attestationValidator: $standardValidator,
        )
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function forAttestationRejectsNonCreationStoredOptions(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential('cred-id')),
            storage: $this->storageWith($this->requestOptions()),
        )
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function forAttestationRejectsRpIdMismatch(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential('cred-id')),
            storage: $this->storageWith($this->creationOptions('other.example.com')),
        )
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function forAttestationWrapsValidationFailuresInDedicatedException(): void
    {
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->method('check')
            ->willThrowException(AuthenticatorResponseVerificationException::create('boom'));

        try {
            $this->verifier(
                serializer: $this->serializerReturning($this->fakeAttestationCredential('cred-id')),
                storage: $this->storageWith($this->creationOptions()),
                attestationValidator: $standardValidator,
            )
                ->forAttestation('example.com')
                ->verify($this->jsonRequest());

            static::fail('Expected ' . WebauthnAuthenticationFailureException::class);
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertNotNull($exception->publicKeyCredential);
            static::assertSame('boom', $exception->getPrevious()?->getMessage());
        }
    }

    #[Test]
    public function forAssertionLoadsTheCredentialAndDelegatesToTheValidator(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $repository = new InMemoryCredentialRepository([$stored]);

        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->with($stored)
            ->willReturn($stored);

        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions()),
            repository: $repository,
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    /**
     * The counter is what detects a cloned authenticator: the value of this ceremony has to be in the store for the
     * next one to be compared with it.
     */
    #[Test]
    public function forAssertionSavesTheUpdatedCredentialRecord(): void
    {
        $repository = new ConvertingCredentialRepository($this->record('cred-id'));

        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
            storage: $this->storageWith($this->requestOptions()),
            repository: $repository,
            assertionValidator: $this->validatorMovingTheCounterTo(42),
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());

        static::assertSame(42, $result->credentialRecord->counter);
        static::assertSame(42, $repository->findOneByCredentialId('cred-id')?->counter);
        static::assertSame(1, $repository->saveCount);
    }

    #[Test]
    public function forAssertionSavesTheUpdatedCredentialRecordThroughTheDeprecatedInterface(): void
    {
        $repository = new LegacyConvertingCredentialRepository($this->record('cred-id'));

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
            storage: $this->storageWith($this->requestOptions()),
            repository: $repository,
            assertionValidator: $this->validatorMovingTheCounterTo(42),
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());

        static::assertSame(42, $repository->findOneByCredentialId('cred-id')?->counter);
    }

    #[Test]
    public function forAssertionSavesInTheOverriddenRepositoryOnly(): void
    {
        $default = new ConvertingCredentialRepository($this->record('cred-id'));
        $override = new ConvertingCredentialRepository($this->record('cred-id'));

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
            storage: $this->storageWith($this->requestOptions()),
            repository: $default,
            assertionValidator: $this->validatorMovingTheCounterTo(42),
        )
            ->forAssertion('example.com')
            ->withCredentialRepository($override)
            ->verify($this->jsonRequest());

        static::assertSame(42, $override->findOneByCredentialId('cred-id')?->counter);
        static::assertSame(0, $default->saveCount);
    }

    #[Test]
    public function forAssertionSavesNothingWhenTheVerificationFails(): void
    {
        $repository = new ConvertingCredentialRepository($this->record('cred-id'));
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->method('check')
            ->willThrowException(AuthenticatorResponseVerificationException::create('Invalid signature.'));

        try {
            $this->verifier(
                serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
                storage: $this->storageWith($this->requestOptions()),
                repository: $repository,
                assertionValidator: $assertionValidator,
            )
                ->forAssertion('example.com')
                ->verify($this->jsonRequest());

            static::fail('Expected ' . WebauthnAuthenticationFailureException::class);
        } catch (WebauthnAuthenticationFailureException) {
            static::assertSame(0, $repository->saveCount);
        }
    }

    /**
     * Reporting a success while the new counter is lost would hide a clone at the next ceremony.
     */
    #[Test]
    public function forAssertionFailsWhenTheUpdatedCredentialRecordCannotBeSaved(): void
    {
        try {
            $this->verifier(
                serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
                storage: $this->storageWith($this->requestOptions()),
                repository: new ConvertingCredentialRepository($this->record('cred-id'), true),
                assertionValidator: $this->validatorMovingTheCounterTo(42),
            )
                ->forAssertion('example.com')
                ->verify($this->jsonRequest());
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('The store is unavailable.', $exception->getPrevious()?->getMessage());

            return;
        }

        static::fail('Expected ' . WebauthnAuthenticationFailureException::class);
    }

    #[Test]
    public function anSpcPaymentSavesTheUpdatedCredentialRecord(): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($fixture->paymentOptions($context), null)->withScope('spc-payment')->withSpc($context));
        $record = $fixture->record();
        $repository = new ConvertingCredentialRepository($record);

        $result = $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK))
            ->forAssertion(SpcFixture::RP_ID)->withSpc()->withScope('spc-payment')
            ->verify($this->jsonRequest(json_encode($fixture->payment($context), JSON_THROW_ON_ERROR)));

        static::assertNotNull($result->spc);
        static::assertSame(1, $repository->saveCount);
        static::assertEquals($result->credentialRecord, $repository->findOneByCredentialId($record->publicKeyCredentialId));
    }

    #[Test]
    public function forAssertionWrapsUnknownCredentialsInDedicatedException(): void
    {
        $repository = new InMemoryCredentialRepository();

        try {
            $this->verifier(
                serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
                storage: $this->storageWith($this->requestOptions()),
                repository: $repository,
            )
                ->forAssertion('example.com')
                ->verify($this->jsonRequest());

            static::fail('Expected ' . WebauthnAuthenticationFailureException::class);
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('cred-id', $exception->publicKeyCredential?->rawId);
        }
    }

    #[Test]
    public function forAssertionRejectsNonRequestStoredOptions(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
            storage: $this->storageWith($this->creationOptions()),
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function attestationRejectsNonJsonContentType(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier()
            ->forAttestation('example.com')
            ->verify(new Request(content: '{}'));
    }

    #[Test]
    public function assertionRejectsNonJsonContentType(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier()
            ->forAssertion('example.com')
            ->verify(new Request(content: '{}'));
    }

    #[Test]
    public function attestationRejectsEmptyBody(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier()
            ->forAttestation('example.com')
            ->verify($this->jsonRequest(''));
    }

    #[Test]
    public function assertionRejectsEmptyBody(): void
    {
        $this->expectException(BadRequestHttpException::class);

        $this->verifier()
            ->forAssertion('example.com')
            ->verify($this->jsonRequest(''));
    }

    #[Test]
    public function withAllowedOriginsBuildsAFreshValidatorAndBypassesTheInjectedOne(): void
    {
        $rawId = 'cred-id';
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())
            ->method('check');

        // Real factory: when withAllowedOrigins() is set the verifier asks it
        // to produce a fresh CSM, then instantiates a fresh validator on top.
        // That fresh validator runs against the synthetic credential built in
        // the test fixture and rejects it (challenge mismatch / etc.), which
        // gets wrapped in WebauthnAuthenticationFailureException.
        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: $this->storageWith($this->creationOptions()),
            attestationValidator: $standardValidator,
            factory: new CeremonyStepManagerFactory(),
        )
            ->forAttestation('example.com')
            ->withAllowedOrigins(['https://app.example.com'])
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withAllowedOriginsOnAssertionBypassesTheInjectedValidator(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions()),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
            factory: new CeremonyStepManagerFactory(),
        )
            ->forAssertion('example.com')
            ->withAllowedOrigins(['https://app.example.com'])
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withMetadataBuildsAFreshValidatorAndBypassesTheInjectedOne(): void
    {
        $rawId = 'cred-id';
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())
            ->method('check');

        // When withMetadata() is set the verifier asks the (cloned) factory to
        // produce a fresh CSM with CheckMetadataStatement enabled, then runs a
        // fresh validator on top. That fresh validator rejects our synthetic
        // credential (challenge mismatch); the failure surfaces as
        // WebauthnAuthenticationFailureException.
        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: $this->storageWith($this->creationOptions()),
            attestationValidator: $standardValidator,
            factory: new CeremonyStepManagerFactory(),
        )
            ->forAttestation('example.com')
            ->withMetadata(
                static::createStub(MetadataStatementRepository::class),
                static::createStub(StatusReportRepository::class),
                static::createStub(CertificateChainValidator::class),
            )
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withoutMetadataBuildsAFreshValidatorWithMetadataSupportDisabled(): void
    {
        $rawId = 'cred-id';
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())
            ->method('check');

        // The factory is pre-configured with metadata support enabled globally
        // (mirrors what `webauthn.metadata` YAML does at boot); withoutMetadata()
        // must opt this verification out by calling
        // `disableMetadataStatementSupport()` on the cloned factory.
        $factory = new CeremonyStepManagerFactory();
        $factory->enableMetadataStatementSupport(
            static::createStub(MetadataStatementRepository::class),
            static::createStub(StatusReportRepository::class),
            static::createStub(CertificateChainValidator::class),
        );

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: $this->storageWith($this->creationOptions()),
            attestationValidator: $standardValidator,
            factory: $factory,
        )
            ->forAttestation('example.com')
            ->withoutMetadata()
            ->verify($this->jsonRequest());
    }

    /**
     * Issue #1003: a multi-tenant application pins the trust anchors of the organization the registration belongs to,
     * for this verification only. The autowired factory keeps verifying without them.
     */
    #[Test]
    public function withEnterpriseAttestationTrustAnchorsVerifiesAnEnterpriseAttestationUpToThem(): void
    {
        $challenge = random_bytes(32);
        $factory = new CeremonyStepManagerFactory();
        $factory->setAttestationStatementSupportManager(PackedAttestationFixture::attestationStatementSupportManager());
        $factory->setAllowedOrigins(['https://localhost']);
        $factory->enableCertificateChainValidator(
            PhpCertificateChainValidator::create(new MockHttpClient(), new MockClock('2027-06-01'))
        );
        $verifier = $this->verifier(
            serializer: $this->serializerReturning(
                PackedAttestationFixture::credential(
                    PackedAttestationFixture::ORGANIZATION,
                    PackedAttestationFixture::MANAGED_DEVICE_AAGUID,
                    $challenge
                )
            ),
            storage: $this->storageWith(PublicKeyCredentialCreationOptions::create(
                rp: PublicKeyCredentialRpEntity::create('', 'localhost'),
                user: PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'),
                challenge: $challenge,
                pubKeyCredParams: [PublicKeyCredentialParameters::createPk(-7)],
                attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
            )),
            attestationValidator: AuthenticatorAttestationResponseValidator::create($factory->creationCeremony()),
            factory: $factory,
        )
            ->forAttestation('localhost')
            ->withSaveCredential(false);

        $result = $verifier
            ->withEnterpriseAttestationTrustAnchors([
                PackedAttestationFixture::rootCertificate(PackedAttestationFixture::ORGANIZATION),
            ])
            ->verify($this->jsonRequest());

        static::assertSame(
            PackedAttestationFixture::MANAGED_DEVICE_AAGUID,
            $result->credentialRecord->aaguid->toRfc4122()
        );

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $verifier->verify($this->jsonRequest());
    }

    #[Test]
    public function withTopOriginValidatorBuildsAFreshAttestationValidator(): void
    {
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential('cred-id')),
            storage: $this->storageWith($this->creationOptions()),
            attestationValidator: $standardValidator,
            factory: new CeremonyStepManagerFactory(),
        )
            ->forAttestation('example.com')
            ->withTopOriginValidator(static::createStub(TopOriginValidator::class))
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withCounterCheckerBuildsAFreshAssertionValidator(): void
    {
        $stored = $this->record('cred-id');
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential('cred-id')),
            storage: $this->storageWith($this->requestOptions()),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
            factory: new CeremonyStepManagerFactory(),
        )
            ->forAssertion('example.com')
            ->withCounterChecker(static::createStub(CounterChecker::class))
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withOptionsStorageOverridesTheLookupForThisVerification(): void
    {
        $alternative = new InMemoryOptionsStorage();
        $alternative->store(Item::create($this->creationOptions(), null));

        $rawId = 'cred-id';
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::once())
            ->method('check')
            ->willReturn($this->record($rawId));
        $repository = new SaveableInMemoryCredentialRepository();

        // The default storage is empty; without the override the verifier
        // would fail the storage lookup and bubble up a BadRequest. With the
        // override, the alternative storage hands back valid options and the
        // verification proceeds normally.
        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAttestationCredential($rawId)),
            storage: new InMemoryOptionsStorage(),
            repository: $repository,
            attestationValidator: $standardValidator,
        )
            ->forAttestation('example.com')
            ->withOptionsStorage($alternative)
            ->verify($this->jsonRequest());

        static::assertSame($rawId, $result->credentialRecord->publicKeyCredentialId);
    }

    #[Test]
    public function withCredentialRepositoryOverridesTheLookupForAssertion(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $emptyRepo = new InMemoryCredentialRepository();
        $alternativeRepo = new InMemoryCredentialRepository([$stored]);

        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions()),
            repository: $emptyRepo,
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->withCredentialRepository($alternativeRepo)
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    #[Test]
    public function forAttestationReturnsAttestationVerifier(): void
    {
        static::assertInstanceOf(
            WebauthnAttestationVerifier::class,
            $this->verifier()
                ->forAttestation('example.com')
        );
    }

    #[Test]
    public function forAssertionReturnsAssertionVerifier(): void
    {
        static::assertInstanceOf(WebauthnAssertionVerifier::class, $this->verifier()->forAssertion('example.com'));
    }

    /**
     * The ceremony is started on the control panel and the assertion comes from
     * another origin of the same allow list: the replay described by
     * w3c/webauthn#2466.
     */
    #[Test]
    public function ceremonyOriginPinningRejectsAResponseProducedOnAnotherAllowedOrigin(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions(), null, 'https://portal.example.com'),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->withCeremonyOriginPinning()
            ->verify($this->jsonRequest());
    }

    /**
     * The default port and the host case are normalised on both sides before
     * the comparison.
     */
    #[Test]
    public function ceremonyOriginPinningAcceptsTheOriginTheCeremonyWasStartedOn(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions(), null, 'https://Example.com:443'),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->withCeremonyOriginPinning()
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    #[Test]
    public function ceremonyOriginPinningFailsClosedWhenTheStoredCeremonyHasNoOrigin(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions()),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->withCeremonyOriginPinning()
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function ceremonyOriginPinningIsDisabledByDefault(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $result = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions(), null, 'https://portal.example.com'),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    #[Test]
    public function ceremonyOriginPinningCanBeTurnedOnGloballyAndOffPerVerification(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $verifier = $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions(), null, 'https://portal.example.com'),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
            ceremonyOriginPinning: true,
        );

        $result = $verifier->forAssertion('example.com')
            ->withCeremonyOriginPinning(false)
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    #[Test]
    public function ceremonyOriginPinningTurnedOnGloballyAppliesWithoutAPerVerificationCall(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $this->expectException(WebauthnAuthenticationFailureException::class);

        $this->verifier(
            serializer: $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            storage: $this->storageWith($this->requestOptions(), null, 'https://portal.example.com'),
            repository: new InMemoryCredentialRepository([$stored]),
            assertionValidator: $assertionValidator,
            ceremonyOriginPinning: true,
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function aVerifierRedeemsTheOptionsOfTheHelpersByDefault(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $result = $this->verifier(
            $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            $this->scopedStorageWith($this->requestOptions(), AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE),
            new InMemoryCredentialRepository([$stored]),
            null,
            null,
            $assertionValidator,
        )
            ->forAssertion('example.com')
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    #[Test]
    public function aVerifierBoundToAScopeRedeemsTheOptionsIssuedUnderThatScope(): void
    {
        $rawId = 'cred-id';
        $stored = $this->record($rawId);
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::once())
            ->method('check')
            ->willReturn($stored);

        $result = $this->verifier(
            $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            $this->scopedStorageWith($this->requestOptions(), 'step_up'),
            new InMemoryCredentialRepository([$stored]),
            null,
            null,
            $assertionValidator,
        )
            ->forAssertion('example.com')
            ->withScope('step_up')
            ->verify($this->jsonRequest());

        static::assertSame($stored, $result->credentialRecord);
    }

    /**
     * A challenge obtained from an endpoint with weaker requirements (user
     * verification preferred instead of required, for instance) must not be
     * redeemed at another one.
     */
    #[Test]
    #[DataProvider('foreignScopes')]
    public function aVerifierRefusesTheOptionsIssuedUnderAnotherScope(string $itemScope, ?string $verifierScope): void
    {
        $rawId = 'cred-id';
        $assertionValidator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $assertionValidator->expects(static::never())
            ->method('check');

        $verifier = $this->verifier(
            $this->serializerReturning($this->fakeAssertionCredential($rawId)),
            $this->scopedStorageWith($this->requestOptions(), $itemScope),
            new InMemoryCredentialRepository([$this->record($rawId)]),
            null,
            null,
            $assertionValidator,
        )
            ->forAssertion('example.com');
        if ($verifierScope !== null) {
            $verifier = $verifier->withScope($verifierScope);
        }

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('The options were not issued by this endpoint.');

        $verifier->verify($this->jsonRequest());
    }

    /**
     * @return iterable<string, array{string, ?string}>
     */
    public static function foreignScopes(): iterable
    {
        yield 'a firewall' => ['firewall.main', null];
        yield 'a request controller' => ['controllers.request.default', null];
        yield 'the default scope of the helpers' => [AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE, 'step_up'];
        yield 'another scope of the helpers' => ['checkout', 'step_up'];
    }

    #[Test]
    public function forAttestationRefusesTheOptionsIssuedByACreationController(): void
    {
        $standardValidator = $this->createMock(AuthenticatorAttestationResponseValidator::class);
        $standardValidator->expects(static::never())
            ->method('check');

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('The options were not issued by this endpoint.');

        $this->verifier(
            $this->serializerReturning($this->fakeAttestationCredential('cred-id')),
            $this->scopedStorageWith($this->creationOptions(), 'controllers.creation.default'),
            new SaveableInMemoryCredentialRepository(),
            $standardValidator,
        )
            ->forAttestation('example.com')
            ->verify($this->jsonRequest());
    }

    #[Test]
    public function withScopeRefusesAnEmptyScopeOnAVerifier(): void
    {
        $this->expectException(LogicException::class);

        $this->verifier()
            ->forAssertion('example.com')
            ->withScope('');
    }

    #[Test]
    #[DataProvider('wrongSpcScopes')]
    public function spcVerificationRequiresBothAMarkerAndMatchingScope(bool $marked, ?string $scope): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $item = Item::create($fixture->paymentOptions($context), null)->withScope($scope);
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::once())->method('get')->with($fixture->challenge)->willReturn($marked ? $item->withSpc($context) : $item);
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findOneByCredentialId');

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('The options were not issued by this endpoint.');
        $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK))
            ->forAssertion(SpcFixture::RP_ID)->withSpc()->withScope('spc-payment')
            ->verify($this->jsonRequest(json_encode($fixture->payment($context), JSON_THROW_ON_ERROR)));
    }

    public static function wrongSpcScopes(): iterable
    {
        yield 'legacy options under the right scope' => [false, 'spc-payment'];
        yield 'marked options without scope' => [true, null];
        yield 'marked options with an empty scope' => [true, ''];
        yield 'marked options in the default scope' => [true, AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE];
        yield 'marked payment options with an enrollment scope' => [true, 'spc-enrollment'];
        yield 'marked continuation used for a normal payment' => [true, 'spc-payment-continuation'];
    }

    #[Test]
    #[DataProvider('wrongSpcOptionTypes')]
    public function spcVerificationRejectsTheWrongStoredOptionsTypeEvenUnderTheRightScope(
        bool $registration,
        string $scope,
        string $message,
    ): void {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $options = $registration ? $fixture->paymentOptions($context) : $fixture->registrationOptions();
        $credential = $registration ? $fixture->registration($context) : $fixture->payment($context);
        $item = Item::create($options, $registration ? $fixture->registrationOptions()->user : null)
            ->withScope($scope)->withSpc($context);
        $storage = $this->createMock(SpcOptionsStorage::class);
        $storage->expects(static::once())->method('get')->with($fixture->challenge)->willReturn($item);
        $repository = $this->createMockForIntersectionOfInterfaces([CredentialRecordRepositoryInterface::class, CanSaveCredentialRecord::class]);
        $repository->expects(static::never())->method('findOneByCredentialId');
        $repository->expects(static::never())->method('findAllForUserEntity');
        $repository->expects(static::never())->method('saveCredentialRecord');
        $helper = $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK));
        $verifier = $registration ? $helper->forAttestation(SpcFixture::RP_ID) : $helper->forAssertion(SpcFixture::RP_ID);

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage($message);
        $verifier->withSpc()->withScope($scope)->verify($this->jsonRequest(json_encode($credential, JSON_THROW_ON_ERROR)));
    }

    public static function wrongSpcOptionTypes(): iterable
    {
        yield 'payment options at enrollment' => [true, 'spc-enrollment', 'The stored options are not creation options.'];
        yield 'creation options at payment' => [false, 'spc-payment', 'The stored options are not request options.'];
    }

    #[Test]
    public function spcWithTheDefaultScopeFailsBeforeReadingTheRequestOrStorage(): void
    {
        $serializer = $this->createMock(SerializerInterface::class);
        $serializer->expects(static::never())->method('deserialize');
        $storage = $this->createMock(OptionsStorage::class);
        $storage->expects(static::never())->method('get');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SPC requires a dedicated options scope.');
        $this->verifier(serializer: $serializer, storage: $storage)->forAssertion(SpcFixture::RP_ID)->withSpc()->verify($this->jsonRequest());
    }

    #[Test]
    #[DataProvider('spcVerificationCeremonies')]
    public function spcVerificationRequiresACompatibleStoreBeforeReadingTheRequest(bool $registration): void
    {
        $serializer = $this->createMock(SerializerInterface::class);
        $serializer->expects(static::never())->method('deserialize');
        $storage = $this->createMock(OptionsStorage::class);
        $storage->expects(static::never())->method('get');
        $helper = $this->verifier(serializer: $serializer, storage: $storage);
        $verifier = $registration ? $helper->forAttestation(SpcFixture::RP_ID) : $helper->forAssertion(SpcFixture::RP_ID);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('SPC requires an SPC-compatible options store.');
        $verifier->withSpc()->withScope('spc')->verify($this->jsonRequest());
    }

    public static function spcVerificationCeremonies(): iterable
    {
        yield 'registration' => [true];
        yield 'payment' => [false];
    }

    #[Test]
    #[DataProvider('directSpcVerifiers')]
    public function spcInheritsTheFactoryDispatcherWhenDirectlyConstructed(bool $useWrapper): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($fixture->paymentOptions($context), null)->withScope('spc-payment')->withSpc($context));
        $repository = new InMemoryCredentialRepository([$fixture->record()]);
        $clock = new MockClock(SpcFixture::CLOCK);
        $serializer = SpcFixture::serializer();
        $factory = new CeremonyStepManagerFactory();
        $events = [];
        $dispatcher = static::createStub(EventDispatcherInterface::class);
        $dispatcher->method('dispatch')->willReturnCallback(static function (object $event) use (&$events): object {
            if ($event instanceof AuthenticatorAssertionResponseValidationSucceededEvent) {
                $events[] = $event;
            }

            return $event;
        });
        $factory->setEventDispatcher($dispatcher);
        $helper = $useWrapper
            ? $this->verifier(serializer: $serializer, storage: $storage, repository: $repository, factory: $factory, clock: $clock)->forAssertion(SpcFixture::RP_ID)
            : new WebauthnAssertionVerifier($serializer, $storage, static::createStub(AuthenticatorAssertionResponseValidator::class), $repository, $factory, SpcFixture::RP_ID, $clock);

        $outcome = $helper->withSpc()->withScope('spc-payment')
            ->verify($this->jsonRequest(json_encode($fixture->payment($context), JSON_THROW_ON_ERROR)));
        static::assertNotNull($outcome->spc);
        static::assertCount(1, $events);
    }

    public static function directSpcVerifiers(): iterable
    {
        yield 'response helper factory' => [true];
        yield 'concrete verifier' => [false];
    }

    #[Test]
    #[DataProvider('spcSubdomainPolicies')]
    public function spcSubdomainOverridesApplyWithoutReplacingTheInheritedOrigins(bool $allowedGlobally): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context('https://checkout.' . SpcFixture::RP_ID);
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($fixture->paymentOptions($context), null)->withSpc($context)->withScope('spc-payment'));
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins([SpcFixture::ORIGIN], $allowedGlobally);
        $helper = $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: new InMemoryCredentialRepository([$fixture->record()]), factory: $factory, clock: new MockClock(SpcFixture::CLOCK))
            ->forAssertion(SpcFixture::RP_ID)->withSpc()->withScope('spc-payment');
        $request = $this->jsonRequest(json_encode($fixture->payment($context), JSON_THROW_ON_ERROR));
        $denied = $allowedGlobally ? $helper->withAllowSubdomains(false) : $helper;
        $allowed = $allowedGlobally ? $helper : $helper->withAllowSubdomains();

        try {
            $denied->verify($request);
            static::fail('Subdomain was accepted by the restrictive endpoint.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertStringContainsString('Subdomains are not allowed', $exception->getPrevious()?->getPrevious()?->getMessage() ?? '');
        }
        static::assertNotNull($allowed->verify($request)->spc);
    }

    public static function spcSubdomainPolicies(): iterable
    {
        yield 'narrow a permissive inherited policy' => [true];
        yield 'allow subdomains independently of the global policy' => [false];
    }

    #[Test]
    public function spcCanDisableTheInheritedTopOriginValidatorOnOneVerifier(): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context(top: SpcFixture::MERCHANT, cross: true);
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($fixture->paymentOptions($context), null)->withSpc($context)->withScope('spc-payment'));
        $factory = new CeremonyStepManagerFactory();
        $factory->enableTopOriginValidator(new HostTopOriginValidator($context->topOrigin));
        $verifier = $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: new InMemoryCredentialRepository([$fixture->record()]), factory: $factory, clock: new MockClock(SpcFixture::CLOCK))
            ->forAssertion(SpcFixture::RP_ID)->withSpc()->withScope('spc-payment');
        $request = $this->jsonRequest(json_encode($fixture->payment($context), JSON_THROW_ON_ERROR));

        try {
            $verifier->withTopOriginValidator(null)->verify($request);
            static::fail('The cross-origin call had no configured top-origin validator.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertStringContainsString('no TopOriginValidator', $exception->getPrevious()?->getPrevious()?->getMessage() ?? '');
        }
        static::assertNotNull($verifier->verify($request)->spc);
    }

    #[Test]
    #[DataProvider('spcRegistrationAccounts')]
    public function spcEnrollmentRequiresTheTrustedAccountToMatchStoredOptions(?string $handle): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $options = $fixture->registrationOptions();
        $user = $handle === null ? null : PublicKeyCredentialUserEntity::create('other', $handle, 'Other');
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($options, $user)->withSpc($context)->withScope('spc-enrollment'));
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findOneByCredentialId');
        $verifier = $this->verifier(serializer: SpcFixture::serializer(), storage: $storage, repository: $repository, clock: new MockClock(SpcFixture::CLOCK))
            ->forAttestation(SpcFixture::RP_ID)->withSpc()->withScope('spc-enrollment')->withSaveCredential(false);

        try {
            $verifier->verify($this->jsonRequest(json_encode($fixture->registration($context), JSON_THROW_ON_ERROR)));
            static::fail('Registration returned a credential without the stored account.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('The stored SPC account does not match.', $exception->getPrevious()?->getMessage());
        }
    }

    public static function spcRegistrationAccounts(): iterable
    {
        yield 'no stored user' => [null];
        yield 'other stored user' => ["other\0\xff"];
    }

    #[Test]
    public function ordinaryConditionalRegistrationStillUsesTheConfiguredOriginOverride(): void
    {
        $fixture = new SpcFixture();
        $context = SpcFixture::context();
        $options = $fixture->registrationOptions('conditional');
        $serializer = SpcFixture::serializer();
        $factory = new CeremonyStepManagerFactory();
        $factory->setAttestationStatementSupportManager(SpcFixture::attestationSupport());
        $factory->setAllowedOrigins([SpcFixture::MERCHANT]);
        $verifier = $this->verifier(serializer: $serializer, storage: $this->storageWith($options, $options->user), factory: $factory)
            ->forAttestation(SpcFixture::RP_ID)->withAllowedOrigins([SpcFixture::ORIGIN])->withSaveCredential(false);

        $result = $verifier->verify($this->jsonRequest(json_encode($fixture->registration($context, null, flags: 0), JSON_THROW_ON_ERROR)));
        static::assertNull($result->spc);
        static::assertSame($fixture->credentialId, $result->credentialRecord->publicKeyCredentialId);
    }

    private function verifier(
        ?SerializerInterface $serializer = null,
        ?OptionsStorage $storage = null,
        ?CredentialRecordRepositoryInterface $repository = null,
        ?AuthenticatorAttestationResponseValidator $attestationValidator = null,
        ?AuthenticatorAttestationResponseValidator $conditionalAttestationValidator = null,
        ?AuthenticatorAssertionResponseValidator $assertionValidator = null,
        ?CeremonyStepManagerFactory $factory = null,
        bool $ceremonyOriginPinning = false,
        ?ClockInterface $clock = null,
    ): WebauthnResponseVerifier {
        return new WebauthnResponseVerifier(
            $serializer ?? $this->realSerializer(),
            $storage ?? new InMemoryOptionsStorage(),
            $repository ?? new InMemoryCredentialRepository(),
            $attestationValidator ?? static::createStub(AuthenticatorAttestationResponseValidator::class),
            $conditionalAttestationValidator ?? static::createStub(AuthenticatorAttestationResponseValidator::class),
            $assertionValidator ?? static::createStub(AuthenticatorAssertionResponseValidator::class),
            $factory ?? new CeremonyStepManagerFactory(),
            $ceremonyOriginPinning,
            $clock,
        );
    }

    private function realSerializer(): SerializerInterface
    {
        $manager = AttestationStatementSupportManager::create();
        $manager->add(NoneAttestationStatementSupport::create());

        return (new WebauthnSerializerFactory($manager))->create();
    }

    private function serializerReturning(PublicKeyCredential $credential): SerializerInterface
    {
        $serializer = $this->createMock(SerializerInterface::class);
        $serializer->method('deserialize')
            ->willReturn($credential);

        return $serializer;
    }

    private function jsonRequest(string $content = '{"foo":"bar"}'): Request
    {
        return new Request(content: $content, server: [
            'CONTENT_TYPE' => 'application/json',
        ]);
    }

    private function storageWith(
        PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options,
        ?PublicKeyCredentialUserEntity $user = null,
        ?string $ceremonyOrigin = null,
    ): OptionsStorage {
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($options, $user, $ceremonyOrigin));

        return $storage;
    }

    private function scopedStorageWith(
        PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options,
        string $scope,
    ): OptionsStorage {
        $storage = new InMemoryOptionsStorage();
        $storage->store(Item::create($options, null)->withScope($scope));

        return $storage;
    }

    private function creationOptions(string $rpId = 'example.com'): PublicKeyCredentialCreationOptions
    {
        return PublicKeyCredentialCreationOptions::create(
            rp: PublicKeyCredentialRpEntity::create('', $rpId),
            user: PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice'),
            challenge: random_bytes(32),
        );
    }

    private function requestOptions(string $rpId = 'example.com'): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(challenge: random_bytes(32), rpId: $rpId);
    }

    private function fakeAttestationCredential(string $rawId): PublicKeyCredential
    {
        $challenge = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $clientData = new CollectedClientData(json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => 'https://example.com',
        ]) ?: '', [
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => 'https://example.com',
        ]);
        $response = new AuthenticatorAttestationResponse(
            $clientData,
            static::createStub(AttestationObject::class),
            [],
        );

        return new PublicKeyCredential(
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            rawId: $rawId,
            response: $response,
        );
    }

    private function fakeAssertionCredential(string $rawId): PublicKeyCredential
    {
        $challenge = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $clientData = new CollectedClientData(json_encode([
            'type' => 'webauthn.get',
            'challenge' => $challenge,
            'origin' => 'https://example.com',
        ]) ?: '', [
            'type' => 'webauthn.get',
            'challenge' => $challenge,
            'origin' => 'https://example.com',
        ]);
        $response = new AuthenticatorAssertionResponse(
            $clientData,
            static::createStub(AuthenticatorData::class),
            'signature',
            null,
        );

        return new PublicKeyCredential(
            type: PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            rawId: $rawId,
            response: $response,
        );
    }

    private function validatorMovingTheCounterTo(int $counter): AuthenticatorAssertionResponseValidator
    {
        $validator = $this->createMock(AuthenticatorAssertionResponseValidator::class);
        $validator->expects(static::once())
            ->method('check')
            ->willReturnCallback(static function (CredentialRecord $record) use ($counter): CredentialRecord {
                $record->counter = $counter;

                return $record;
            });

        return $validator;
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
