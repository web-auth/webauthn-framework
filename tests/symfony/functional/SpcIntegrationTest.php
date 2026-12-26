<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use const E_USER_DEPRECATED;
use Error;
use Exception;
use const JSON_THROW_ON_ERROR;
use LogicException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\NullLogger;
use function restore_error_handler;
use RuntimeException;
use function set_error_handler;
use Stringable;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\EventListener\ErrorListener;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\KernelEvents;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorData;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Storage\CacheStorage;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\Bundle\Security\Storage\SpcOptionsStorage;
use Webauthn\Bundle\Service\WebauthnCreationOptionsBuilder;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;
use Webauthn\Bundle\Service\WebauthnRequestOptionsBuilder;
use Webauthn\Bundle\Service\WebauthnResponseVerifier;
use Webauthn\CeremonyStep\HostTopOriginValidator;
use Webauthn\Counter\CounterChecker;
use Webauthn\CredentialRecord;
use Webauthn\Event\AuthenticatorAssertionResponseValidationSucceededEvent;
use Webauthn\MetadataService\CertificateChain\CertificateChainValidator;
use Webauthn\MetadataService\MetadataStatementRepository;
use Webauthn\MetadataService\Statement\MetadataStatement;
use Webauthn\MetadataService\StatusReportRepository;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcPaymentInput;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\SaveableInMemoryCredentialRepository;
use Webauthn\Tests\SpcCeremonyFixture as Fixture;
use Webauthn\Tests\SpcFixtureSet;

/**
 * @internal
 */
final class SpcIntegrationTest extends WebauthnTestCase
{
    protected static function getKernelClass(): string
    {
        return SpcAppKernel::class;
    }

    #[Test]
    #[DataProvider('browserReplays')]
    public function replaysTheSharedCredentialsWithTheBundle(string $store, string $case, bool $required = false): void
    {
        $storage = $this->storage($store);
        $repository = new SaveableInMemoryCredentialRepository();
        $serializer = Fixture::serializer();
        ['payload' => $fixture, 'specification' => $expected] = (new SpcFixtureSet())->case($case);
        $context = new SpcContext(...(array) $fixture->context);
        $this->clock()->modify('@' . ($context->expiresAt - 1));
        $issuerOrigin = 'https://issuer.example.test';
        static::assertSame(
            $expected->browserBoundProof,
            isset($fixture->credential->clientExtensionResults->payment->browserBoundSignature),
        );
        if ($required && ! $expected->browserBoundProof) {
            $this->expectException(WebauthnAuthenticationFailureException::class);
        }
        if ($expected->ceremony === 'registration') {
            $options = $serializer->deserialize(json_encode($fixture->options, JSON_THROW_ON_ERROR), PublicKeyCredentialCreationOptions::class, 'json');
            $storage->store(Item::create($options, $options->user, $issuerOrigin)->withScope('spc-enrollment')
                ->withSpc($context)->withRequiredBrowserBoundKey($required));
            $result = $this->verifiers()->forAttestation($options->rp->id)
                ->withScope('spc-enrollment')->withSpc()->withOptionsStorage($storage)->withCredentialRepository($repository)
                ->withAllowedOrigins([$context->origin])->withTopOriginValidator(new HostTopOriginValidator($context->topOrigin))
                ->verify($this->request((array) $fixture->credential));
            static::assertSame($expected->registrationPaymentVerified, $repository->has($result->credentialRecord->publicKeyCredentialId));
        } else {
            $options = $serializer->deserialize(json_encode($fixture->options, JSON_THROW_ON_ERROR), PublicKeyCredentialRequestOptions::class, 'json');
            $record = $serializer->deserialize(json_encode($fixture->record, JSON_THROW_ON_ERROR), CredentialRecord::class, 'json');
            $repository->saveCredentialRecord($record);
            $storage->store(Item::create($options, null, $issuerOrigin)->withScope('spc-payment')
                ->withSpc($context)->withRequiredBrowserBoundKey($required));
            $result = $this->verifiers()->forAssertion($options->rpId)
                ->withScope('spc-payment')->withSpc()->withOptionsStorage($storage)->withCredentialRepository($repository)
                ->withAllowedOrigins([$context->origin])->withTopOriginValidator(new HostTopOriginValidator($context->topOrigin))
                ->verify($this->request((array) $fixture->credential));
        }

        static::assertNotNull($result->spc);
        static::assertSame($expected->registrationPaymentPresent, $result->spc->registrationPaymentPresent);
        static::assertSame($expected->registrationPaymentVerified, $result->spc->registrationPaymentVerified);
        static::assertSame($result->credentialRecord, $result->spc->credentialRecord);
        static::assertSame($fixture->credential->rawId, Base64UrlSafe::encodeUnpadded($result->credentialRecord->publicKeyCredentialId));
        static::assertSame($fixture->credentialPublicKey, Base64UrlSafe::encodeUnpadded($result->credentialRecord->credentialPublicKey));
        static::assertSame($fixture->expectedClientDataJSON, Base64UrlSafe::encodeUnpadded($result->publicKeyCredential->response->clientDataJSON->rawData));
    }

    public static function browserReplays(): iterable
    {
        foreach (['session', 'cache'] as $store) {
            foreach (['packed-registration', 'payment-assertion', 'chrome-top-level-registration', 'chrome-iframe-registration', 'chrome-top-level-payment', 'chrome-iframe-payment'] as $case) {
                yield $store . ' ' . $case => [$store, $case];
                yield $store . ' ' . $case . ' with required proof' => [$store, $case, true];
            }
        }
    }

    #[Test]
    #[DataProvider('transactionStores')]
    public function replaysTheNativeRegistrationWithBrowserBoundProof(string $store): void
    {
        $storage = $this->storage($store);
        ['payload' => $fixture] = (new SpcFixtureSet())->case('registration-with-bbk');
        $context = Fixture::context('https://localhost');
        $options = Fixture::serializer()->deserialize(json_encode($fixture->options->default, JSON_THROW_ON_ERROR), PublicKeyCredentialCreationOptions::class, 'json');
        $storage->store(Item::create($options, $options->user)->withSpc($context)->withScope('spc-enrollment'));
        $verifier = $this->verifiers()->forAttestation('localhost')->withSpc()->withScope('spc-enrollment')->withOptionsStorage($storage)
            ->withAllowedOrigins([$context->origin])->withSaveCredential(false);

        $outcome = $verifier->verify($this->request((array) $fixture->credential));
        static::assertTrue($outcome->spc?->registrationPaymentPresent);
        static::assertTrue($outcome->spc?->registrationPaymentVerified);
        static::assertSame($fixture->credential->response->clientDataJSON, Base64UrlSafe::encodeUnpadded($outcome->publicKeyCredential->response->clientDataJSON->rawData));

        $storage->store(Item::create($options, $options->user)->withSpc($context)->withScope('spc-enrollment'));
        $fixture->credential->clientExtensionResults->payment->browserBoundSignature->signature = 'AA';
        $this->expectException(WebauthnAuthenticationFailureException::class);
        $this->expectExceptionMessage('SPC verification failed.');
        $verifier->verify($this->request((array) $fixture->credential));
    }

    /**
     * @param list<'none'|'packed'|'invalid packed'>|null $compoundStatements
     */
    #[Test]
    #[DataProvider('registrationPolicies')]
    public function savesOnlyConfirmedRegistrationsUnderTheSelectedPolicy(
        string $name,
        bool $save,
        bool $conditional,
        bool $paymentPresent,
        bool $attestation,
        bool $proof,
        bool $verified,
        ?array $compoundStatements = null,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage($name);
        $repository = $this->createMockForIntersectionOfInterfaces([CredentialRecordRepositoryInterface::class, CanSaveCredentialRecord::class]);
        $repository->expects($save ? static::once() : static::never())->method('findOneByCredentialId')->with($fixture->credentialId)->willReturn(null);
        $repository->expects($save && $verified ? static::once() : static::never())->method('saveCredentialRecord');
        $builder = $this->creation($fixture, $context, $storage);
        $issued = $builder->withMediation($conditional ? 'conditional' : null)->build($this->request());
        $envelope = $fixture->registration(
            $context,
            $paymentPresent ? true : null,
            withProof: $proof,
            flags: $conditional ? AuthenticatorData::FLAG_UV : AuthenticatorData::FLAG_UV | AuthenticatorData::FLAG_UP,
            clientChanges: $this->issuedChallenge($issued),
            withAttestation: $attestation,
            compoundStatements: $compoundStatements,
        );
        $envelope['mediation'] = $conditional ? 'required' : 'conditional';
        $result = $this->verifiers()->forAttestation(Fixture::RP_ID)->withScope('spc-enrollment')->withSpc()
            ->withOptionsStorage($storage)->withCredentialRepository($repository)->withSaveCredential($save)
            ->withAllowedOrigins([Fixture::ORIGIN])->verify($this->request($envelope));

        static::assertSame($paymentPresent, $result->spc?->registrationPaymentPresent);
        static::assertSame($verified, $result->spc?->registrationPaymentVerified);
        static::assertSame($fixture->handle, $result->userEntity?->id);
        static::assertSame($fixture->credentialId, $result->credentialRecord->publicKeyCredentialId);
        static::assertSame(Fixture::RP_ID, $result->credentialRecord->rpId);
        if ($compoundStatements !== null) {
            static::assertSame(AttestationStatement::TYPE_NONE, $result->credentialRecord->attestationType);
        }
    }

    public static function registrationPolicies(): iterable
    {
        foreach (['session', 'cache'] as $name) {
            foreach ([
                'automatic' => true,
                'manual' => false,
            ] as $setting => $save) {
                foreach ([
                    'interactive' => false,
                    'conditional' => true,
                ] as $mode => $conditional) {
                    foreach ([
                        'signed empty dictionary' => [true, true, false, true],
                        'unsigned empty dictionary' => [true, false, false, false],
                        'signed data without a dictionary' => [false, true, false, false],
                        'unsigned data without a dictionary' => [false, false, false, false],
                        'browser-bound proof and none attestation' => [true, false, true, true],
                        'compound with a signed child and a none child' => [true, false, false, true, ['packed', 'none']],
                        'compound with only none children' => [true, false, false, false, ['none', 'none']],
                    ] as $evidence => $registration) {
                        yield "{$name} {$setting} {$mode} {$evidence}" => [$name, $save, $conditional, ...$registration];
                    }
                }
            }
        }
    }

    #[Test]
    #[DataProvider('transactionStores')]
    public function aRequestCannotChangeInteractiveEnrollmentIntoConditionalEnrollment(string $store): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage($store);
        $issued = $this->creation($fixture, $context, $storage)->build($this->request());
        $response = $fixture->registration($context, flags: AuthenticatorData::FLAG_UV, clientChanges: $this->issuedChallenge($issued));
        $response['mediation'] = 'conditional';
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findOneByCredentialId');

        try {
            $this->verifiers()->forAttestation(Fixture::RP_ID)->withSpc()->withScope('spc-enrollment')->withOptionsStorage($storage)
                ->withAllowedOrigins([Fixture::ORIGIN])->withCredentialRepository($repository)->verify($this->request($response));
            static::fail('The response changed the stored mediation requirement.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertStringContainsString('User was not present', $exception->getPrevious()?->getPrevious()?->getMessage() ?? '');
        }
    }

    #[Test]
    #[DataProvider('saveFailures')]
    public function registrationFailureExposesNoSignalDataAndConsumesTheChallenge(string $failure): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage('cache');
        $repository = $this->createMockForIntersectionOfInterfaces([CredentialRecordRepositoryInterface::class, CanSaveCredentialRecord::class]);
        $lookup = $repository->expects(static::once())->method('findOneByCredentialId')->with($fixture->credentialId);
        match ($failure) {
            'duplicate' => $lookup->willReturn($fixture->record()),
            'lookup failed' => $lookup->willThrowException(new RuntimeException('repository unavailable')),
            'save failed' => $lookup->willReturn(null),
        };
        $persist = $repository->expects($failure === 'save failed' ? static::once() : static::never())->method('saveCredentialRecord');
        if ($failure === 'save failed') {
            $persist->willThrowException(new RuntimeException('save outcome unknown'));
        }
        $issued = $this->creation($fixture, $context, $storage)->build($this->request());
        $response = $fixture->registration(
            $context,
            $failure === 'lookup failed' ? null : true,
            clientChanges: $this->issuedChallenge($issued),
            withAttestation: $failure !== 'duplicate',
        );
        $verifier = $this->verifiers()->forAttestation(Fixture::RP_ID)->withScope('spc-enrollment')->withSpc()
            ->withOptionsStorage($storage)->withCredentialRepository($repository)->withAllowedOrigins([Fixture::ORIGIN]);

        try {
            $verifier->verify($this->request($response));
            static::fail('Registration returned a result despite a repository rejection.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('SPC verification failed.', $exception->getMessage());
            static::assertNull($exception->publicKeyCredential);
            static::assertNull($exception->publicKeyCredentialOptions);
            static::assertNotNull($exception->getPrevious());
        }
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('No options found for the given challenge');
        $verifier->verify($this->request($response));
    }

    public static function saveFailures(): iterable
    {
        yield 'duplicate with an unsigned payment dictionary' => ['duplicate'];
        yield 'lookup failure' => ['lookup failed'];
        yield 'indeterminate write' => ['save failed'];
    }

    #[Test]
    #[DataProvider('unconfirmedEnrollmentEndpoints')]
    public function theEnrollmentEndpointKeepsUnconfirmedCredentialsOutOfTheAccount(
        string $store,
        string $policy,
        bool $paymentPresent,
    ): void {
        $client = static::createClient();
        $client->disableReboot();
        $fixture = new Fixture(handle: SpcEnrollmentController::HANDLE);
        $repository = static::getContainer()->get(SaveableInMemoryCredentialRepository::class);
        $existing = [new Fixture("login\0\xff", $fixture->handle), new Fixture("payment\xff\0", $fixture->handle)];
        foreach ($existing as $accepted) {
            $repository->saveCredentialRecord($accepted->record());
        }

        $client->jsonRequest('POST', "https://payment.example.test/spc-enrollment/{$store}/{$policy}/options");
        static::assertResponseIsSuccessful();
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        static::assertSame(
            array_map(static fn (Fixture $credential): string => Base64UrlSafe::encodeUnpadded($credential->credentialId), $existing),
            array_column($issued->excludeCredentials, 'id'),
        );
        $client->jsonRequest('POST', "https://payment.example.test/spc-enrollment/{$store}/{$policy}", $fixture->registration(
            Fixture::context(),
            $paymentPresent ? true : null,
            clientChanges: [
                'challenge' => $issued->challenge,
            ],
            withAttestation: ! $paymentPresent,
        ));

        static::assertResponseStatusCodeSame(422);
        static::assertSame([
            'status' => 'incomplete',
        ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));
        static::assertFalse($client->getResponse()->headers->has('Location'));
        $request = $client->getRequest();
        static::assertFalse($request->hasSession() && $request->getSession()->has('_security_main'));
        static::assertFalse($repository->has($fixture->credentialId));
    }

    public static function unconfirmedEnrollmentEndpoints(): iterable
    {
        foreach (self::enrollmentEndpoints() as $label => $endpoint) {
            yield $label . ' without a payment dictionary' => [...$endpoint, false];
            yield $label . ' with an unsigned empty dictionary' => [...$endpoint, true];
        }
    }

    public static function enrollmentEndpoints(): iterable
    {
        foreach (['session', 'cache'] as $store) {
            foreach (['automatic', 'manual'] as $policy) {
                yield "{$store} {$policy}" => [$store, $policy];
            }
        }
    }

    #[Test]
    #[DataProvider('enrollmentEndpoints')]
    public function theEnrollmentEndpointBindsTheSavePolicyAndPersistsBeforeSuccess(string $store, string $policy): void
    {
        $client = static::createClient();
        $client->disableReboot();
        $fixture = new Fixture(handle: SpcEnrollmentController::HANDLE);
        $otherPolicy = $policy === 'automatic' ? 'manual' : 'automatic';
        $endpoint = "https://payment.example.test/spc-enrollment/{$store}";
        $repository = static::getContainer()->get(SaveableInMemoryCredentialRepository::class);

        $client->jsonRequest('POST', "{$endpoint}/{$policy}/options");
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        $client->jsonRequest('POST', "{$endpoint}/{$otherPolicy}", $fixture->registration(Fixture::context(), clientChanges: [
            'challenge' => $issued->challenge,
        ]));
        static::assertResponseStatusCodeSame(400);
        static::assertFalse($repository->has($fixture->credentialId));

        $client->jsonRequest('POST', "{$endpoint}/{$policy}/options");
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        $client->jsonRequest('POST', "{$endpoint}/{$policy}", $fixture->registration(Fixture::context(), clientChanges: [
            'challenge' => $issued->challenge,
        ]));
        static::assertResponseStatusCodeSame(201);
        static::assertTrue($repository->has($fixture->credentialId));

        $client->jsonRequest('POST', "{$endpoint}/{$policy}/options");
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        $client->jsonRequest('POST', "{$endpoint}/{$policy}", $fixture->registration(Fixture::context(), clientChanges: [
            'challenge' => $issued->challenge,
        ]));
        static::assertResponseStatusCodeSame(400);
        static::assertSame([
            'status' => 'rejected',
        ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));
    }

    #[Test]
    public function theEnrollmentEndpointKeepsFailuresOutOfKernelExceptionLogs(): void
    {
        $client = static::createClient();
        $client->disableReboot();
        $container = static::getContainer();
        $logger = $this->createMock(AbstractLogger::class);
        $logger->expects(static::never())->method('log');
        $container->get('event_dispatcher')->addListener(
            KernelEvents::EXCEPTION,
            (new ErrorListener(null, $logger))->logKernelException(...),
        );
        $credentials = $this->createMockForIntersectionOfInterfaces([CredentialRecordRepositoryInterface::class, CanSaveCredentialRecord::class]);
        $credentials->expects(static::once())->method('findAllForUserEntity')->willThrowException(new RuntimeException('fixture inventory detail'));
        $credentials->expects(static::never())->method('findOneByCredentialId');
        $credentials->expects(static::never())->method('saveCredentialRecord');
        $container->set(SaveableInMemoryCredentialRepository::class, $credentials);
        $endpoint = 'https://payment.example.test/spc-enrollment/cache/manual';

        $client->jsonRequest('POST', "{$endpoint}/options");
        static::assertResponseStatusCodeSame(503);
        static::assertSame([
            'status' => 'unavailable',
        ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));

        $client->jsonRequest('POST', $endpoint, [
            'fixture' => 'invalid credential',
        ]);
        static::assertResponseStatusCodeSame(400);
        static::assertSame([
            'status' => 'rejected',
        ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));
    }

    #[Test]
    #[DataProvider('enrollmentEndpoints')]
    public function theEnrollmentEndpointHandlesUncertainSavesWithoutReadmittingTheChallenge(string $store, string $policy): void
    {
        $client = static::createClient();
        $client->disableReboot();
        $fixture = new Fixture(handle: SpcEnrollmentController::HANDLE);
        $credentials = $this->createMockForIntersectionOfInterfaces([CredentialRecordRepositoryInterface::class, CanSaveCredentialRecord::class]);
        $credentials->expects(static::once())->method('findAllForUserEntity')->willReturn([]);
        $credentials->expects(static::once())->method('findOneByCredentialId')->with($fixture->credentialId)->willReturn(null);
        $failure = $policy === 'manual' ? new Error('save outcome unknown') : new Exception('save outcome unknown');
        $credentials->expects(static::once())->method('saveCredentialRecord')->willThrowException($failure);
        static::getContainer()->set(SaveableInMemoryCredentialRepository::class, $credentials);
        $endpoint = "https://payment.example.test/spc-enrollment/{$store}/{$policy}";
        $client->jsonRequest('POST', "{$endpoint}/options");
        static::assertResponseIsSuccessful();
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        $response = $fixture->registration(Fixture::context(), clientChanges: [
            'challenge' => $issued->challenge,
        ]);

        $client->jsonRequest('POST', $endpoint, $response);
        static::assertResponseStatusCodeSame(400);
        static::assertSame([
            'status' => 'rejected',
        ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));
        static::assertFalse($client->getResponse()->headers->has('Location'));

        $client->jsonRequest('POST', $endpoint, $response);
        static::assertResponseStatusCodeSame(400);
    }

    #[Test]
    #[DataProvider('transactionStores')]
    public function theEnrollmentEndpointRejectsBadProofAsJsonAndSpendsTheChallenge(string $store): void
    {
        $client = static::createClient();
        $client->disableReboot();
        $fixture = new Fixture(handle: SpcEnrollmentController::HANDLE);
        $endpoint = "https://payment.example.test/spc-enrollment/{$store}/automatic";
        $client->jsonRequest('POST', "{$endpoint}/options");
        static::assertResponseIsSuccessful();
        $issued = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
        $response = $fixture->registration(Fixture::context(), withProof: true, clientChanges: [
            'challenge' => $issued->challenge,
        ]);
        $badProof = $response;
        $badProof['clientExtensionResults']['payment']['browserBoundSignature']['signature'] = 'AA';

        foreach ([$badProof, $response] as $attempt) {
            $client->jsonRequest('POST', $endpoint, $attempt);
            static::assertResponseStatusCodeSame(400);
            static::assertSame([
                'status' => 'rejected',
            ], json_decode((string) $client->getResponse()->getContent(), true, flags: JSON_THROW_ON_ERROR));
            static::assertFalse($client->getResponse()->headers->has('Location'));
        }
        static::assertFalse(static::getContainer()->get(SaveableInMemoryCredentialRepository::class)->has($fixture->credentialId));
    }

    #[Test]
    #[DataProvider('transactionStores')]
    public function aScopeFailureConsumesOptionsEvenBeforeTheDeadline(string $store): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage($store);
        $issued = $this->payment($fixture, $context, $storage)->build($this->request());
        $request = $this->request($fixture->payment($context, clientChanges: $this->issuedChallenge($issued)));
        $reader = $this->verifiers()->forAssertion(Fixture::RP_ID)->withSpc()->withOptionsStorage($storage);

        try {
            $reader->withScope('spc-payment-continuation')->verify($request);
            static::fail('Continuation consumed ordinary payment options as its own.');
        } catch (BadRequestHttpException $exception) {
            static::assertSame('The options were not issued by this endpoint.', $exception->getMessage());
        }
        static::assertLessThan($context->expiresAt, $this->clock()->now()->getTimestamp());
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('No options found for the given challenge');
        $reader->withScope('spc-payment')->verify($request);
    }

    #[Test]
    #[DataProvider('clockBoundaries')]
    public function usesTheBundleClockAtIssuanceAndRedemption(string $store, bool $registration, int $delta): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $this->clock()->modify('@' . ($context->expiresAt - 2));
        $storage = $this->storage($store);
        $record = $fixture->record();
        $repository = new SaveableInMemoryCredentialRepository($registration ? [] : [$record]);
        $builder = $registration ? $this->creation($fixture, $context, $storage) : $this->payment($fixture, $context, $storage);
        $issued = $builder->build($this->request());
        $response = $registration ? $fixture->registration($context, clientChanges: $this->issuedChallenge($issued))
            : $fixture->payment($context, clientChanges: $this->issuedChallenge($issued));
        $verifier = $registration ? $this->verifiers()->forAttestation(Fixture::RP_ID)->withScope('spc-enrollment')
            : $this->verifiers()->forAssertion(Fixture::RP_ID)->withScope('spc-payment');
        $verifier = $verifier->withSpc()->withOptionsStorage($storage)->withAllowedOrigins([Fixture::ORIGIN])->withCredentialRepository($repository);
        $this->clock()->modify('@' . ($context->expiresAt + $delta));

        if ($delta >= 0) {
            $this->expectException(BadRequestHttpException::class);
            $this->expectExceptionMessage('The issued SPC ceremony has expired.');
        }
        $result = $verifier->verify($this->request($response));
        static::assertSame($fixture->credentialId, $result->spc?->credentialRecord->publicKeyCredentialId);
    }

    public static function clockBoundaries(): iterable
    {
        foreach (['session', 'cache'] as $store) {
            foreach ([
                'registration' => true,
                'payment' => false,
            ] as $name => $registration) {
                foreach ([-1, 0, 1] as $delta) {
                    yield "{$store} {$name} deadline offset {$delta}" => [$store, $registration, $delta];
                }
            }
        }
    }

    #[Test]
    #[DataProvider('checkoutCallers')]
    public function acceptsTheAuthorizedCallerInsteadOfTheIssuingOrReceivingHttpOrigin(string $origin, string $top, bool $framed): void
    {
        $fixture = new Fixture();
        $context = Fixture::context($origin, $top, $framed);
        $storage = $this->storage('session');
        $record = $fixture->record();
        $repository = new SaveableInMemoryCredentialRepository([$record]);
        $clock = $this->clock();
        $issue = $this->payment($fixture, $context, $storage)->build($this->request([], 'https://issuer.example.test/spc/options'));
        $envelope = $fixture->payment($context, clientChanges: $this->issuedChallenge($issue));
        $source = $this->verifiers()->forAssertion(Fixture::RP_ID);
        $recordingLogger = new class() extends AbstractLogger {
            public array $messages = [];

            /**
             * The parameter is deliberately untyped so that the fixture stays compatible with psr/log 1.x, 2.x and
             * 3.x, which do not declare the same signature.
             *
             * @param string|Stringable $message
             */
            public function log($level, $message, array $context = []): void
            {
                $this->messages[] = [(string) $message, $context];
            }
        };
        $source->setLogger($recordingLogger);
        $successes = [];
        $dispatcher = static::createStub(EventDispatcherInterface::class);
        $dispatcher->method('dispatch')->willReturnCallback(static function (object $event) use (&$successes): object {
            if ($event instanceof AuthenticatorAssertionResponseValidationSucceededEvent) {
                $successes[] = $event;
            }

            return $event;
        });
        $source->setEventDispatcher($dispatcher);
        $counter = $this->createMock(CounterChecker::class);
        $counter->expects(static::once())->method('check')->with($record, 2);
        $scoped = $source->withSpc()->withScope('spc-payment')->withAllowedOrigins([$origin])->withOptionsStorage($storage)
            ->withTopOriginValidator(new HostTopOriginValidator($top))->withCredentialRepository($repository)->withCounterChecker($counter);
        $source->setLogger(new NullLogger());

        $result = $scoped->verify($this->request($envelope));
        static::assertNotNull($result->spc);
        static::assertSame(2, $result->spc->credentialRecord->counter);
        static::assertCount(1, $successes);
        static::assertSame([['SPC payment verified.', [
            'phase' => 'payment',
            'outcome' => 'verified',
        ]]], $recordingLogger->messages);
        static::assertLessThan($context->expiresAt, $clock->now()->getTimestamp());
        $this->expectException(BadRequestHttpException::class);
        $scoped->verify($this->request($envelope));
    }

    public static function checkoutCallers(): iterable
    {
        yield 'top-level RP' => [Fixture::ORIGIN, Fixture::ORIGIN, false];
        yield 'top-level merchant' => [Fixture::MERCHANT, Fixture::MERCHANT, false];
        yield 'RP embedded by merchant' => [Fixture::ORIGIN, Fixture::MERCHANT, true];
    }

    #[Test]
    public function publicationDoesNotOverrideExplicitEnrollmentOrPaymentPolicy(): void
    {
        static::bootKernel([
            'environment' => 'spc_routes_bundle',
        ]);
        $context = Fixture::context('https://published.example.test');
        $fixture = new Fixture();
        $storage = $this->storage('cache');
        $repository = new SaveableInMemoryCredentialRepository();
        $responses = $this->verifiers();
        $register = $responses->forAttestation(Fixture::RP_ID)->withSpc()->withScope('spc-enrollment')
            ->withOptionsStorage($storage)->withCredentialRepository($repository);

        $builder = $this->creation($fixture, $context, $storage);
        $first = $builder->build($this->request());
        try {
            $register->withAllowedOrigins([Fixture::ORIGIN])->verify($this->request($fixture->registration($context, clientChanges: $this->issuedChallenge($first))));
            static::fail('Published origin bypassed the registration policy.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertFalse($repository->has($fixture->credentialId));
            static::assertStringContainsString('allowed origins', $exception->getPrevious()?->getPrevious()?->getMessage() ?? '');
        }

        $next = $builder->build($this->request());
        $enrollment = $register->withAllowedOrigins([$context->origin])->verify($this->request($fixture->registration($context, clientChanges: $this->issuedChallenge($next))));
        static::assertTrue($enrollment->spc?->registrationPaymentVerified);
        $read = $responses->forAssertion(Fixture::RP_ID)->withSpc()->withScope('spc-payment')
            ->withOptionsStorage($storage)->withCredentialRepository($repository);
        $payment = $this->payment($fixture, $context, $storage)->build($this->request());
        try {
            $read->withAllowedOrigins([Fixture::ORIGIN])->verify($this->request($fixture->payment($context, clientChanges: $this->issuedChallenge($payment))));
            static::fail('Enrollment permission bypassed the payment policy.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertStringContainsString('allowed origins', $exception->getPrevious()?->getPrevious()?->getMessage() ?? '');
        }

        $pay = $this->payment($fixture, $context, $storage)->build($this->request());
        $result = $read->withAllowedOrigins([$context->origin])->verify($this->request($fixture->payment($context, clientChanges: $this->issuedChallenge($pay))));
        static::assertSame(2, $result->spc?->credentialRecord->counter);

        $loginFixture = new Fixture();
        $loginRecord = $loginFixture->record();
        $repository->saveCredentialRecord($loginRecord);
        $login = $responses->forAssertion(Fixture::RP_ID)->withScope('login')->withOptionsStorage($storage)
            ->withCredentialRepository($repository)->withAllowedOrigins([Fixture::ORIGIN]);
        $loginOptions = PublicKeyCredentialRequestOptions::create($loginFixture->challenge, Fixture::RP_ID);
        $loginUser = $loginFixture->registrationOptions()->user;
        $storage->store(Item::create($loginOptions, $loginUser, $context->origin)->withScope('login'));
        try {
            $login->verify($this->request($loginFixture->payment($context, clientChanges: [
                'type' => 'webauthn.get',
            ])));
            static::fail('Related-origin enrollment permission crossed into login.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertStringContainsString('allowed origins', $exception->getMessage());
        }
        $storage->store(Item::create($loginOptions, $loginUser, Fixture::ORIGIN)->withScope('login'));
        $loginResult = $login->verify($this->request($loginFixture->payment(Fixture::context(), clientChanges: [
            'type' => 'webauthn.get',
        ])));
        static::assertNull($loginResult->spc);
        static::assertSame($loginFixture->credentialId, $loginResult->credentialRecord->publicKeyCredentialId);
    }

    #[Test]
    public function forwardsMetadataOverridesToTheIsolatedRegistrationVerifier(): void
    {
        $context = Fixture::context();
        $fixture = new Fixture();
        $storage = $this->storage('session');
        $aaguid = 'fdce33c2-425a-42dc-b56d-72b8cca22992';
        $metadata = $this->createMock(MetadataStatementRepository::class);
        $metadata->expects(static::once())->method('findOneByAAGUID')->with($aaguid)->willReturn(static::createStub(MetadataStatement::class));
        $statuses = $this->createMock(StatusReportRepository::class);
        $statuses->expects(static::once())->method('findStatusReportsByAAGUID')->with($aaguid)->willReturn([]);
        $chain = static::createStub(CertificateChainValidator::class);
        $issued = $this->creation($fixture, $context, $storage)->withAttestation('direct')->build($this->request());
        $verifier = $this->verifiers()->forAttestation(Fixture::RP_ID)->withSpc()->withScope('spc-enrollment')
            ->withOptionsStorage($storage)->withAllowedOrigins([Fixture::ORIGIN])->withSaveCredential(false)
            ->withMetadata($metadata, $statuses, $chain, requireStatement: false);

        $result = $verifier->verify($this->request($fixture->registration($context, clientChanges: $this->issuedChallenge($issued), aaguid: $aaguid)));
        static::assertTrue($result->spc?->registrationPaymentVerified);
        static::assertSame($aaguid, (string) $result->credentialRecord->aaguid);

        $retry = $this->creation($fixture, $context, $storage)->withAttestation('direct')->build($this->request());
        $withoutMetadata = $verifier->withoutMetadata()->verify($this->request($fixture->registration($context, clientChanges: $this->issuedChallenge($retry), aaguid: $aaguid)));
        static::assertTrue($withoutMetadata->spc?->registrationPaymentVerified);
    }

    #[Test]
    public function sameHandlesRemainScopedToTheSelectedRepositoryAndRp(): void
    {
        $first = new Fixture(handle: "same\xff\0handle");
        $second = new Fixture(handle: $first->handle);
        $differentRp = 'other.example.test';
        $otherRecord = $second->record();
        $otherRecord->rpId = $differentRp;
        $tenantA = new SaveableInMemoryCredentialRepository([$first->record()]);
        $tenantB = new SaveableInMemoryCredentialRepository([$otherRecord]);
        $storage = $this->storage('cache');
        $user = $first->registrationOptions()->user;
        $options = static::getContainer()->get(WebauthnOptionsResponse::class);
        $base = $options->forCreation(Fixture::RP_ID, $user)->withSpc(Fixture::context())->withScope('spc-enrollment')
            ->withOptionsStorage($storage)->withCredentialRepository($tenantA)
            ->withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria::create('platform', 'required', 'preferred'))
            ->withExtensions([PaymentExtension::register()]);
        $other = $options->forCreation($differentRp, $user)->withSpc(Fixture::context('https://' . $differentRp))->withScope('spc-enrollment')
            ->withOptionsStorage($storage)->withCredentialRepository($tenantB)
            ->withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria::create('platform', 'required', 'preferred'))
            ->withExtensions([PaymentExtension::register()]);

        foreach ([[$base, $first], [$other, $second], [$base, $first]] as [$builder, $expected]) {
            $json = json_decode((string) $builder->build($this->request())->getContent(), flags: JSON_THROW_ON_ERROR);
            static::assertSame([Base64UrlSafe::encodeUnpadded($expected->credentialId)], array_column($json->excludeCredentials, 'id'));
        }
    }

    #[Test]
    #[DataProvider('transactionStores')]
    public function aScopedApplicationClaimLeavesOtherPaymentsUntouched(string $store): void
    {
        $context = Fixture::context();
        $fixture = new Fixture();
        $shared = $this->storage($store);
        $record = $fixture->record();
        $repository = new SaveableInMemoryCredentialRepository([$record]);
        $clock = $this->clock();
        $ordinary = new SpcTransactionStorage($shared, 'spc-payment', $clock);
        $other = new SpcTransactionStorage($shared, 'spc-payment', $clock);
        $continuation = new SpcTransactionStorage($shared, 'spc-payment-continuation', $clock);
        $verifier = $this->verifiers()->forAssertion(Fixture::RP_ID)->withSpc()->withAllowedOrigins([Fixture::ORIGIN])
            ->withCredentialRepository($repository);
        $base = $this->payment($fixture, $context, $shared);
        $first = $base->withOptionsStorage($ordinary)->build($this->request());
        $ordinary->activate();
        $second = $base->withOptionsStorage($other)->build($this->request());
        $other->activate();
        $approved = $base->withOptionsStorage($continuation)->withScope('spc-payment-continuation')->build($this->request());
        $continuation->activate();
        $firstResponse = $fixture->payment($context, clientChanges: $this->issuedChallenge($first));
        $secondResponse = $fixture->payment($context, counter: 3, clientChanges: $this->issuedChallenge($second));
        $approvedResponse = $fixture->payment($context, counter: 4, clientChanges: $this->issuedChallenge($approved));
        $forFirst = $verifier->withScope('spc-payment')->withOptionsStorage($ordinary);

        foreach ([$secondResponse, $approvedResponse] as $wrongResponse) {
            try {
                $forFirst->verify($this->request($wrongResponse));
                static::fail('A response crossed a pending operation.');
            } catch (BadRequestHttpException $exception) {
                static::assertSame('No options found for the given challenge', $exception->getMessage());
            }
        }
        static::assertSame(0, $ordinary->claims);
        static::assertSame(0, $other->claims);
        static::assertSame(0, $continuation->claims);
        static::assertSame(1, $record->counter);

        try {
            $forFirst->verify($this->request([
                'invalid' => true,
            ]));
            static::fail('An invalid envelope reached the claim.');
        } catch (BadRequestHttpException $exception) {
            static::assertSame('Unable to deserialize the request body', $exception->getMessage());
            static::assertSame(0, $ordinary->claims);
        }
        $badFirst = $fixture->payment($context, array_replace(Fixture::terms($context), [
            'total' => [
                'currency' => 'USD',
                'value' => '0.00',
            ],
        ]), clientChanges: $this->issuedChallenge($first));
        try {
            $forFirst->verify($this->request($badFirst));
            static::fail('An incorrect signed total was accepted.');
        } catch (WebauthnAuthenticationFailureException) {
            static::assertSame(1, $ordinary->claims);
            static::assertSame(1, $record->counter);
        }
        try {
            $forFirst->verify($this->request($firstResponse));
            static::fail('A failed verification restored its claim.');
        } catch (BadRequestHttpException $exception) {
            static::assertSame('No options found for the given challenge', $exception->getMessage());
            static::assertSame(1, $ordinary->claims);
        }

        $actual = $verifier->withScope('spc-payment')->withOptionsStorage($other)->verify($this->request($secondResponse));
        static::assertSame(3, $actual->spc?->credentialRecord->counter);
        $approvedResult = $verifier->withScope('spc-payment-continuation')->withOptionsStorage($continuation)->verify($this->request($approvedResponse));
        static::assertSame(4, $approvedResult->spc?->credentialRecord->counter);
        static::assertSame(1, $other->claims);
        static::assertSame(1, $continuation->claims);
    }

    #[Test]
    #[DataProvider('unavailableTransactionBindings')]
    public function aPaymentRequiresAnActiveCurrentBindingBeforeLookingUpOptions(string $store, string $state): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $clock = $this->clock();
        $backingStore = $this->storage($store);
        $storedChallenges = [];
        $lookups = [];
        $observedStore = static::createStub(SpcOptionsStorage::class);
        $observedStore->method('store')->willReturnCallback(static function (Item $item) use ($backingStore, &$storedChallenges): void {
            $backingStore->store($item);
            $storedChallenges[] = $item->getPublicKeyCredentialOptions()->challenge;
        });
        $observedStore->method('get')->willReturnCallback(static function (string $challenge) use ($backingStore, &$lookups): Item {
            $lookups[] = $challenge;

            return $backingStore->get($challenge);
        });
        $payment = new SpcTransactionStorage($observedStore, 'spc-payment', $clock);
        $other = new SpcTransactionStorage($observedStore, 'spc-payment', $clock);
        $builder = $this->payment($fixture, $context, $state === 'unbound' ? $observedStore : $payment);
        $issued = $builder->build($this->request());
        // A partially issued operation has stored options but the RP has yet to commit its binding.
        if ($state === 'expired' || $state === 'superseded') {
            $payment->activate();
        }
        if ($state === 'superseded') {
            $builder->build($this->request());
            $payment->activate();
        }

        $laterContext = new SpcContext($context->origin, $context->topOrigin, $context->crossOrigin, $context->expiresAt + 60);
        $otherIssued = $this->payment($fixture, $laterContext, $other)->build($this->request());
        $other->activate();
        if ($state === 'expired') {
            $clock->modify('@' . $context->expiresAt);
        }

        $record = $fixture->record();
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::once())->method('findOneByCredentialId')->with($fixture->credentialId)->willReturn($record);
        $verifier = $this->verifiers()->forAssertion(Fixture::RP_ID)->withSpc()->withScope('spc-payment')
            ->withAllowedOrigins([Fixture::ORIGIN])->withCredentialRepository($repository);
        $issuedChallenge = $this->issuedChallenge($issued);
        static::assertContains(Base64UrlSafe::decodeNoPadding($issuedChallenge['challenge']), $storedChallenges);
        $response = $fixture->payment($context, clientChanges: $issuedChallenge);

        try {
            $verifier->withOptionsStorage($payment)->verify($this->request($response));
            static::fail('The unavailable payment reached verification.');
        } catch (BadRequestHttpException $exception) {
            static::assertSame('No options found for the given challenge', $exception->getMessage());
            static::assertSame(
                $state === 'expired' ? 'The pending operation has expired.' : 'No matching pending operation.',
                $exception->getPrevious()?->getMessage(),
            );
        }
        static::assertSame([], $lookups);
        static::assertSame(0, $payment->claims);
        static::assertSame(0, $other->claims);
        static::assertSame(1, $record->counter);

        $challenge = $this->issuedChallenge($otherIssued);
        $otherResponse = $fixture->payment($laterContext, clientChanges: $challenge);
        $result = $verifier->withOptionsStorage($other)->verify($this->request($otherResponse));
        static::assertSame(2, $result->spc?->credentialRecord->counter);
        static::assertSame([Base64UrlSafe::decodeNoPadding($challenge['challenge'])], $lookups);
        static::assertSame(1, $other->claims);
    }

    public static function unavailableTransactionBindings(): iterable
    {
        foreach (['session', 'cache'] as $store) {
            foreach (['unbound', 'partially issued', 'expired', 'superseded'] as $state) {
                yield $store . ' ' . $state => [$store, $state];
            }
        }
    }

    public static function transactionStores(): iterable
    {
        yield 'session' => ['session'];
        yield 'cache' => ['cache'];
    }

    #[Test]
    #[DataProvider('legacySessionPolicies')]
    public function legacySessionsKeepTheirDeadlineAndHonorTheVerifierPolicy(
        bool $required,
        bool $proof,
        int $secondsFromDeadline,
        ?string $failure,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage('session');
        $options = $fixture->paymentOptions($context);
        $session = static::getContainer()->get(RequestStack::class)->getSession();
        $session->set('WEBAUTHN_PUBLIC_KEY_OPTIONS-' . hash('xxh128', $options->challenge), [
            'options' => $options,
            'userEntity' => $fixture->registrationOptions()->user,
            'ceremonyOrigin' => null,
            'scope' => 'spc-payment',
            'spcContext' => (array) $context,
        ]);
        $this->clock()->modify('@' . ($context->expiresAt + $secondsFromDeadline));
        $verifier = $this->verifiers()->forAssertion(Fixture::RP_ID)->withSpc()->withScope('spc-payment')
            ->withOptionsStorage($storage)->withCredentialRepository(new SaveableInMemoryCredentialRepository([$fixture->record()]))
            ->withAllowedOrigins([Fixture::ORIGIN])->withRequiredBrowserBoundKey($required);

        if ($failure !== null) {
            $this->expectException($failure);
        }
        set_error_handler(static fn (): bool => true, E_USER_DEPRECATED);
        try {
            $result = $verifier->verify($this->request($fixture->payment($context, withProof: $proof)));
        } finally {
            restore_error_handler();
        }
        static::assertSame($fixture->credentialId, $result->spc?->credentialRecord->publicKeyCredentialId);
    }

    public static function legacySessionPolicies(): iterable
    {
        yield 'optional proof at the existing deadline minus one second' => [false, false, -1, null];
        yield 'valid proof satisfying the current verifier' => [true, true, -1, null];
        yield 'missing proof refused by the current verifier' => [true, false, -1, WebauthnAuthenticationFailureException::class];
        yield 'expired legacy session' => [false, false, 0, BadRequestHttpException::class];
    }

    #[Test]
    #[DataProvider('proofPolicies')]
    public function appliesTheStricterIssuedOrVerificationPolicy(
        string $store,
        string $ceremony,
        bool $issuedRequired,
        bool $verifierRequired,
        bool $withProof,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context();
        $storage = $this->storage($store);
        $registration = $ceremony !== 'payment';
        $conditional = $ceremony === 'conditional';
        $repository = new SaveableInMemoryCredentialRepository($registration ? [] : [$fixture->record()]);
        $builder = $registration
            ? $this->creation($fixture, $context, $storage)->withMediation($conditional ? 'conditional' : null)
            : $this->payment($fixture, $context, $storage);
        $configuredBuilder = $issuedRequired && ! $withProof
            ? $builder->withRequiredBrowserBoundKey()
            : $builder->withRequiredBrowserBoundKey($issuedRequired);
        static::assertNotSame($builder, $configuredBuilder);
        $issued = $configuredBuilder->build($this->request([
            'requireBrowserBoundKey' => false,
        ]));
        $json = json_decode((string) $issued->getContent(), true, flags: JSON_THROW_ON_ERROR);
        static::assertArrayNotHasKey('requireBrowserBoundKey', $json);
        $envelope = $registration
            ? $fixture->registration(
                $context,
                $conditional || $withProof ? true : null,
                withProof: $withProof,
                flags: $conditional ? AuthenticatorData::FLAG_UV : AuthenticatorData::FLAG_UV | AuthenticatorData::FLAG_UP,
                clientChanges: $this->issuedChallenge($issued),
                withAttestation: false,
            )
            : $fixture->payment($context, withProof: $withProof, clientChanges: $this->issuedChallenge($issued));
        $verifier = $registration
            ? $this->verifiers()->forAttestation(Fixture::RP_ID)->withScope('spc-enrollment')
            : $this->verifiers()->forAssertion(Fixture::RP_ID)->withScope('spc-payment');
        $configuredVerifier = $verifierRequired && ! $withProof
            ? $verifier->withRequiredBrowserBoundKey()
            : $verifier->withRequiredBrowserBoundKey($verifierRequired);
        static::assertNotSame($verifier, $configuredVerifier);
        $configuredVerifier = $configuredVerifier->withSpc()->withOptionsStorage($storage)->withCredentialRepository($repository)
            ->withAllowedOrigins([Fixture::ORIGIN]);

        if (! $withProof && ($issuedRequired || $verifierRequired)) {
            $this->expectException(WebauthnAuthenticationFailureException::class);
            try {
                $configuredVerifier->verify($this->request($envelope));
            } finally {
                static::assertSame(! $registration, $repository->has($fixture->credentialId));
            }

            return;
        }

        $result = $configuredVerifier->verify($this->request($envelope));
        static::assertSame($fixture->credentialId, $result->spc?->credentialRecord->publicKeyCredentialId);
        static::assertSame($registration ? $withProof : null, $result->spc?->registrationPaymentVerified);
        static::assertSame(! $registration || $withProof, $repository->has($fixture->credentialId));
    }

    public static function proofPolicies(): iterable
    {
        foreach (['session', 'cache'] as $store) {
            foreach (['interactive', 'conditional', 'payment'] as $ceremony) {
                foreach ([
                    'optional on both' => [false, false],
                    'issuer requires' => [true, false],
                    'verifier requires' => [false, true],
                    'both require' => [true, true],
                ] as $policy => [$issuer, $verifier]) {
                    yield "{$store} {$ceremony} {$policy} without proof" => [$store, $ceremony, $issuer, $verifier, false];
                }
                yield "{$store} {$ceremony} required with proof" => [$store, $ceremony, true, true, true];
            }
        }
    }

    #[Test]
    #[DataProvider('ordinaryProofPolicyEndpoints')]
    public function rejectsProofPolicyOnOrdinaryEndpoints(string $endpoint, bool $required): void
    {
        $fixture = new Fixture();
        $options = static::getContainer()->get(WebauthnOptionsResponse::class);
        $helper = match ($endpoint) {
            'creation' => $options->forCreation(Fixture::RP_ID, $fixture->registrationOptions()->user),
            'request' => $options->forRequest(Fixture::RP_ID),
            'attestation' => $this->verifiers()->forAttestation(Fixture::RP_ID),
            'assertion' => $this->verifiers()->forAssertion(Fixture::RP_ID),
        };
        $helper = $helper->withRequiredBrowserBoundKey($required);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('A browser-bound key policy requires SPC');
        if ($helper instanceof WebauthnCreationOptionsBuilder || $helper instanceof WebauthnRequestOptionsBuilder) {
            $helper->build($this->request());
        } else {
            $helper->verify($this->request());
        }
    }

    public static function ordinaryProofPolicyEndpoints(): iterable
    {
        foreach (['creation', 'request', 'attestation', 'assertion'] as $endpoint) {
            yield "{$endpoint} true" => [$endpoint, true];
            yield "{$endpoint} false" => [$endpoint, false];
        }
    }

    private function creation(Fixture $fixture, SpcContext $context, OptionsStorage $storage): WebauthnCreationOptionsBuilder
    {
        return static::getContainer()->get(WebauthnOptionsResponse::class)->forCreation(Fixture::RP_ID, $fixture->registrationOptions()->user)
            ->withSpc($context)->withScope('spc-enrollment')->withOptionsStorage($storage)
            ->withCredentialRepository(new SaveableInMemoryCredentialRepository())
            ->withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria::create('platform', 'required', 'preferred'))
            ->withExtensions([PaymentExtension::register()]);
    }

    private function payment(Fixture $fixture, SpcContext $context, OptionsStorage $storage): WebauthnRequestOptionsBuilder
    {
        return static::getContainer()->get(WebauthnOptionsResponse::class)->forRequest(Fixture::RP_ID)
            ->withSpc($context)->withScope('spc-payment')->withOptionsStorage($storage)->withUser($fixture->registrationOptions()->user)
            ->withUserVerification('required')->withExtensions([SpcPaymentInput::fromArray(Fixture::terms($context))->toExtension()])
            ->withAllowCredentials([$fixture->record()->getPublicKeyCredentialDescriptor()]);
    }

    private function verifiers(): WebauthnResponseVerifier
    {
        return static::getContainer()->get(WebauthnResponseVerifier::class);
    }

    private function clock(): MockClock
    {
        return static::getContainer()->get('test.spc_clock');
    }

    private function storage(string $name): SpcOptionsStorage
    {
        if ($name === 'cache') {
            return new CacheStorage(new ArrayAdapter());
        }

        $stack = static::getContainer()->get(RequestStack::class);
        $request = new Request();
        $request->setSession(new Session(new MockArraySessionStorage()));
        $stack->push($request);

        return new SessionStorage($stack);
    }

    private function request(array $data = [], string $uri = 'https://api.example.test/spc'): Request
    {
        return Request::create($uri, 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
        ], content: json_encode($data, JSON_THROW_ON_ERROR));
    }

    private function issuedChallenge(JsonResponse $response): array
    {
        return [
            'challenge' => json_decode((string) $response->getContent(), flags: JSON_THROW_ON_ERROR)->challenge,
        ];
    }
}

/**
 * Models one authenticated pending operation and its single-use claim for the integration test.
 */
final class SpcTransactionStorage implements SpcOptionsStorage
{
    public int $claims = 0;

    /**
     * @var array{challenge: string, expiresAt: int}|null
     */
    private ?array $staged = null;

    /**
     * @var array{challenge: string, expiresAt: int}|null
     */
    private ?array $binding = null;

    public function __construct(
        private readonly SpcOptionsStorage $storage,
        private readonly string $scope,
        private readonly ClockInterface $clock,
    ) {
    }

    public function store(Item $item): void
    {
        $context = $item->getSpcContext();
        if ($item->getScope() !== $this->scope || $context === null) {
            throw new RuntimeException('The operation did not issue scoped SPC options.');
        }
        $this->binding = null;
        $this->staged = null;
        $this->storage->store($item);
        $this->staged = [
            'challenge' => $item->getPublicKeyCredentialOptions()->challenge,
            'expiresAt' => $context->expiresAt,
        ];
    }

    public function activate(): void
    {
        // The RP activates the binding only after the options response is ready.
        $this->binding = $this->staged ?? throw new RuntimeException('No staged options to activate.');
        $this->staged = null;
    }

    public function get(string $challenge): Item
    {
        $binding = $this->binding;
        if ($binding === null || ! hash_equals($binding['challenge'], $challenge)) {
            throw new BadRequestHttpException('No matching pending operation.');
        }
        $this->binding = null;
        if ($this->clock->now()->getTimestamp() >= $binding['expiresAt']) {
            throw new BadRequestHttpException('The pending operation has expired.');
        }
        ++$this->claims;

        return $this->storage->get($challenge);
    }
}
