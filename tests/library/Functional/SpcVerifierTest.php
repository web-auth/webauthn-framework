<?php

declare(strict_types=1);

namespace Webauthn\Tests\Functional;

use CBOR\MapObject;
use CBOR\TextStringObject;
use Cose\Algorithms;
use function in_array;
use function is_int;
use const JSON_THROW_ON_ERROR;
use LogicException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\AbstractLogger;
use Stringable;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Serializer\SerializerInterface;
use TypeError;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AttestationStatement\CompoundAttestationStatementSupport;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorData;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\HostTopOriginValidator;
use Webauthn\ClientDataCollector\ClientDataCollector;
use Webauthn\ClientDataCollector\ClientDataCollectorManager;
use Webauthn\ClientDataCollector\PaymentClientDataCollector;
use Webauthn\Counter\ThrowExceptionIfInvalid;
use Webauthn\Event\AuthenticatorAssertionResponseValidationSucceededEvent;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\Exception\CounterException;
use Webauthn\Exception\InvalidDataException;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\Tests\SpcCeremonyFixture as Fixture;
use Webauthn\Tests\SpcRegistrationFixture;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * @internal
 */
final class SpcVerifierTest extends TestCase
{
    private CeremonyStepManagerFactory $factory;

    private SerializerInterface $serializer;

    protected function setUp(): void
    {
        parent::setUp();
        $this->factory = new CeremonyStepManagerFactory();
        $this->factory->setAttestationStatementSupportManager(Fixture::attestationSupport());
        $this->serializer = Fixture::serializer();
    }

    #[Test]
    #[DataProvider('registrationEvidence')]
    public function distinguishesRegistrationEvidenceWithEitherMediation(
        ?string $mediation,
        ?bool $dictionary,
        bool $bbk,
        bool $withAttestation,
        bool $verified,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context();
        $options = $fixture->registrationOptions($mediation);
        $flags = AuthenticatorData::FLAG_UV | ($mediation === null ? AuthenticatorData::FLAG_UP : 0);
        $credential = $this->parse($fixture->registration($context, $dictionary, $bbk, $flags, withAttestation: $withAttestation));

        $result = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
            $credential,
            $options,
            Fixture::RP_ID,
            $context
        );

        static::assertSame($dictionary !== null, $result->registrationPaymentPresent);
        static::assertSame($verified, $result->registrationPaymentVerified);
        static::assertSame($fixture->credentialId, $result->credentialRecord->publicKeyCredentialId);
        static::assertTrue($result->credentialRecord->uvInitialized);
        static::assertSame($fixture->handle, $result->credentialRecord->userHandle);
    }

    public static function registrationEvidence(): iterable
    {
        foreach ([
            'interactive' => null,
            'conditional' => 'conditional',
        ] as $label => $mediation) {
            yield $label . ' proof pair and signed attestation' => [$mediation, true, true, true, true];
            yield $label . ' proof pair and none attestation' => [$mediation, true, true, false, true];
            yield $label . ' signed empty dictionary' => [$mediation, true, false, true, true];
            yield $label . ' unsigned empty dictionary' => [$mediation, true, false, false, false];
            yield $label . ' signed data without a dictionary' => [$mediation, null, false, true, false];
            yield $label . ' unsigned data without a dictionary' => [$mediation, null, false, false, false];
        }
    }

    #[Test]
    #[DataProvider('registrationEvidence')]
    public function requiresProofForBothCreationMediations(
        ?string $mediation,
        ?bool $dictionary,
        bool $bbk,
        bool $withAttestation,
        bool $verified,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context();
        $flags = AuthenticatorData::FLAG_UV | ($mediation === null ? AuthenticatorData::FLAG_UP : 0);
        $credential = $this->parse($fixture->registration($context, $dictionary, $bbk, $flags, withAttestation: $withAttestation));
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $required = $verifier->withRequiredBrowserBoundKey();
        $options = $fixture->registrationOptions($mediation);

        static::assertSame($verified, $required->withRequiredBrowserBoundKey(false)->register($credential, $options, Fixture::RP_ID, $context)->registrationPaymentVerified);
        static::assertSame($verified, $verifier->register($credential, $options, Fixture::RP_ID, $context)->registrationPaymentVerified);
        if (! $bbk) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
        }

        $result = $required->register($credential, $options, Fixture::RP_ID, $context);
        static::assertTrue($result->registrationPaymentVerified);
    }

    #[Test]
    public function keepsProofRequirementsAndLoggersScopedToTheirClones(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $credential = $this->parse($fixture->payment($context));
        $options = $fixture->paymentOptions($context);
        $originalLogger = new SpcTestLogger();
        $requiredLogger = new SpcTestLogger();
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $verifier->setLogger($originalLogger);
        $required = $verifier->withRequiredBrowserBoundKey();
        $required->setLogger($requiredLogger);

        $verifier->verifyPayment($fixture->record(), $credential, $options, Fixture::RP_ID, null, $context);
        try {
            $required->verifyPayment($fixture->record(), $credential, $options, Fixture::RP_ID, null, $context);
            static::fail('Required mode accepted a payment without browser-bound proof.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('Browser-bound proof is required for this ceremony.', $exception->getPrevious()?->getMessage());
        }
        static::assertSame([[
            'SPC payment verified.', [
                'phase' => 'payment',
                'outcome' => 'verified',
            ]]], $originalLogger->entries);
        static::assertSame([[
            'SPC payment rejected.', [
                'phase' => 'payment',
                'outcome' => 'rejected',
            ]]], $requiredLogger->entries);
    }

    #[Test]
    #[DataProvider('failedIndependentProofs')]
    public function requiresBothIndependentProofsWhenOffered(string $ceremony, bool $badBrowserProof, string $reason): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->withRequiredBrowserBoundKey();
        $registration = $ceremony === 'registration';
        $payload = $registration
            ? $fixture->registration($context, withProof: true, compoundStatements: $badBrowserProof ? null : ['invalid packed', 'packed'])
            : $fixture->payment($context, withProof: true);
        if ($badBrowserProof) {
            $payload['clientExtensionResults']['payment']['browserBoundSignature']['signature'] = 'AA';
        } elseif (! $registration) {
            $payload['response']['signature'] = 'AA';
        }

        try {
            $credential = $this->parse($payload);
            if ($registration) {
                $verifier->register($credential, $fixture->registrationOptions(), Fixture::RP_ID, $context);
            } else {
                $verifier->verifyPayment($fixture->record(), $credential, $fixture->paymentOptions($context), Fixture::RP_ID, null, $context);
            }
            static::fail('The ceremony accepted only one of its two proofs.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertStringContainsString($reason, $exception->getPrevious()?->getMessage() ?? '');
        }
    }

    public static function failedIndependentProofs(): iterable
    {
        yield 'bad attestation with valid browser proof' => ['registration', false, 'Invalid attestation statement'];
        yield 'bad browser proof with valid packed attestation' => ['registration', true, 'browserBoundSignature verification failed'];
        yield 'bad passkey signature with valid browser proof' => ['payment', false, 'Invalid signature'];
        yield 'bad browser proof with valid passkey signature' => ['payment', true, 'browserBoundSignature verification failed'];
    }

    #[Test]
    #[DataProvider('noncanonicalKeyPolicies')]
    public function preservesExistingKeyAcceptanceInBothProofModes(bool $registration, bool $required): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $payload = $registration
            ? $fixture->registration($context, withProof: true, canonicalBrowserKey: false)
            : $fixture->payment($context, withProof: true, canonicalBrowserKey: false);
        $credential = $this->parse($payload);
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->withRequiredBrowserBoundKey($required);
        $rs256 = PublicKeyCredentialParameters::createPk(Algorithms::COSE_ALGORITHM_RS256);

        // The fixture uses an ES256 browser-bound key with the COSE labels in a different order.
        if ($registration) {
            $options = $fixture->registrationOptions();
            $options->extensions = AuthenticationExtensions::create([PaymentExtension::register([$rs256])]);
            $result = $verifier->register($credential, $options, Fixture::RP_ID, $context);
            static::assertTrue($result->registrationPaymentVerified);
        } else {
            $options = $fixture->paymentOptions($context, [
                'browserBoundPubKeyCredParams' => [$rs256],
            ]);
            $result = $verifier->verifyPayment($fixture->record(), $credential, $options, Fixture::RP_ID, null, $context);
            static::assertNull($result->registrationPaymentVerified);
        }
        static::assertSame($fixture->credentialId, $result->credentialRecord->publicKeyCredentialId);
    }

    public static function noncanonicalKeyPolicies(): iterable
    {
        yield 'optional registration' => [true, false];
        yield 'required registration' => [true, true];
        yield 'optional payment' => [false, false];
        yield 'required payment' => [false, true];
    }

    /**
     * @param list<'none'|'packed'|'invalid packed'> $statements
     */
    #[Test]
    #[DataProvider('compoundRegistrationEvidence')]
    public function distinguishesVerifiedCompoundEvidenceFromTheAttestationType(
        ?string $mediation,
        array $statements,
        float|int $threshold,
        ?bool $expected,
    ): void {
        $compound = new CompoundAttestationStatementSupport();
        if (is_int($threshold)) {
            $compound->setMinimum($threshold);
        } else {
            $compound->setRatio($threshold);
        }
        $this->factory->setAttestationStatementSupportManager(Fixture::attestationSupport($compound));
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $fixture = new Fixture();
        $context = Fixture::context();
        $options = $fixture->registrationOptions($mediation);
        $flags = AuthenticatorData::FLAG_UV | ($mediation === null ? AuthenticatorData::FLAG_UP : 0);
        $credential = $this->parse($fixture->registration($context, flags: $flags, compoundStatements: $statements));
        if ($expected === null) {
            try {
                $verifier->register($credential, $options, Fixture::RP_ID, $context);
                static::fail('Registration returned a credential despite a rejected compound attestation.');
            } catch (AuthenticatorResponseVerificationException $exception) {
                static::assertSame('Invalid attestation statement.', $exception->getPrevious()?->getMessage());
            }

            return;
        }

        $result = $verifier->register($credential, $options, Fixture::RP_ID, $context);

        static::assertTrue($result->registrationPaymentPresent);
        static::assertSame($expected, $result->registrationPaymentVerified);
        static::assertSame(AttestationStatement::TYPE_NONE, $result->credentialRecord->attestationType);
    }

    public static function compoundRegistrationEvidence(): iterable
    {
        foreach ([
            'interactive' => null,
            'conditional' => 'conditional',
        ] as $label => $mediation) {
            yield $label . ' signed and none' => [$mediation, ['packed', 'none'], 1.0, true];
            yield $label . ' only none' => [$mediation, ['none', 'none'], 1.0, false];
            yield $label . ' ratio accepts only the none child' => [$mediation, ['invalid packed', 'none'], 0.5, false];
            yield $label . ' minimum accepts the signed and none children' => [$mediation, ['none', 'packed', 'invalid packed'], 2, true];
            yield $label . ' minimum accepts only the none children' => [$mediation, ['none', 'none', 'invalid packed'], 2, false];
            yield $label . ' rejected despite a verified signature' => [$mediation, ['packed', 'invalid packed', 'none'], 1.0, null];
        }
    }

    #[Test]
    #[DataProvider('signedBytes')]
    public function verifiesTheOriginalBytesAndRefusesReserializedData(string $flow, bool $bom, ?bool $registrationPayment = true): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $marker = [
            'other_keys_can_be_added_here' => 'unknown field',
        ];
        $envelope = $flow === 'registration'
            ? $fixture->registration($context, $registrationPayment, clientChanges: $marker, bom: $bom)
            : $fixture->payment($context, clientChanges: $marker, bom: $bom);
        $credential = $this->parse($envelope);
        $response = $credential->credential->response;
        static::assertSame(
            Base64UrlSafe::decodeNoPadding($envelope['response']['clientDataJSON']),
            $response->clientDataJSON->rawData
        );
        static::assertSame($marker['other_keys_can_be_added_here'], $response->clientDataJSON->get('other_keys_can_be_added_here'));
        if ($flow === 'registration') {
            static::assertSame(
                $registrationPayment === true,
                $verifier->register($credential, $fixture->registrationOptions(), Fixture::RP_ID, $context)->registrationPaymentPresent,
            );
        } else {
            static::assertNull($verifier->verifyPayment($fixture->record(), $credential, $fixture->paymentOptions($context), Fixture::RP_ID, $fixture->handle, $context)->registrationPaymentPresent);
        }
        $bytes = $response->clientDataJSON->rawData;
        $changed = $bom ? substr($bytes, 3) : str_replace('unknown field', 'changed field', $bytes);
        $envelope['response']['clientDataJSON'] = Base64UrlSafe::encodeUnpadded($changed);
        $tampered = $this->parse($envelope);
        $this->expectException(AuthenticatorResponseVerificationException::class);
        if ($flow === 'registration') {
            $verifier->register($tampered, $fixture->registrationOptions(), Fixture::RP_ID, $context);
        } else {
            $verifier->verifyPayment($fixture->record(), $tampered, $fixture->paymentOptions($context), Fixture::RP_ID, $fixture->handle, $context);
        }
    }

    public static function signedBytes(): iterable
    {
        foreach (['registration', 'payment'] as $flow) {
            yield $flow . ' BOM and unknown field' => [$flow, true];
            yield $flow . ' unknown field without BOM' => [$flow, false];
        }
        yield 'registration without payment still verifies attestation bytes' => ['registration', true, null];
    }

    #[Test]
    #[DataProvider('callers')]
    public function verifiesOriginAndAncestorScopeIndependently(
        string $origin,
        string $top,
        bool $cross,
        bool $extra,
        ?string $allowedOrigin = null,
    ): void {
        $fixture = new Fixture();
        $context = Fixture::context($origin, $top, $cross);
        $this->factory->setAllowedOrigins([$allowedOrigin ?? $origin]);
        $this->factory->enableTopOriginValidator(new HostTopOriginValidator($context->topOrigin));
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $options = $fixture->paymentOptions(
            $context,
            extraExtensions: $extra ? [AuthenticationExtension::create('credProps', true)] : [],
        );
        $result = $verifier->verifyPayment(
            $fixture->record(),
            $this->parse($fixture->payment($context, withProof: true)),
            $options,
            Fixture::RP_ID,
            null,
            $context,
        );

        static::assertNull($result->registrationPaymentPresent);
        static::assertSame(2, $result->credentialRecord->counter);
    }

    public static function callers(): iterable
    {
        yield 'top-level RP' => [Fixture::ORIGIN, Fixture::ORIGIN, false, true];
        yield 'top-level merchant' => [Fixture::MERCHANT, Fixture::MERCHANT, false, false];
        yield 'RP framed by merchant' => [Fixture::ORIGIN, Fixture::MERCHANT, true, true];
        yield 'distinct caller, top and RP' => [Fixture::MERCHANT, 'https://checkout.example.test', true, false];
        yield 'RP caller and top with intervening cross-origin ancestor' => [Fixture::ORIGIN, Fixture::ORIGIN, true, true];
        yield 'RP caller at explicit default port' => ['HTTPS://PAYMENT.EXAMPLE.TEST:443', Fixture::ORIGIN, false, true];
        yield 'host-only allowlist entry' => [Fixture::ORIGIN, Fixture::ORIGIN, false, true, 'PAYMENT.EXAMPLE.TEST'];
        yield 'allowlist entry with a trailing slash' => [Fixture::ORIGIN, Fixture::ORIGIN, false, true, 'HTTPS://PAYMENT.EXAMPLE.TEST:443/'];
        yield 'framed RP with a canonicalized top-origin policy' => [
            Fixture::ORIGIN, 'HTTPS://MERCHANT.EXAMPLE.TEST:443', true, true,
        ];
        yield 'expanded IPv6 top-level merchant' => ['https://[2001:0DB8:0:0:0:0:0:1]:443', 'https://[2001:db8::1]', false, false];
    }

    #[Test]
    #[DataProvider('invalidRegistration')]
    public function rejectsInvalidRegistrationScope(string $failure, string $reason): void
    {
        $fixture = new Fixture(credentialId: match ($failure) {
            'too long credential ID' => str_repeat('a', 1024),
            default => null,
        }, handle: $failure === 'empty account handle' ? '' : null);
        $context = Fixture::context();
        $host = Fixture::RP_ID;
        if (in_array($failure, ['related-origin context', 'wrong implicit host'], true)) {
            $context = Fixture::context(Fixture::MERCHANT);
            $this->factory->setAllowedOrigins([Fixture::MERCHANT]);
        }
        if (in_array($failure, ['conditional frame', 'frame without validator'], true)) {
            $context = Fixture::context(top: Fixture::MERCHANT, cross: true);
        }
        $options = $fixture->registrationOptions(
            in_array($failure, ['conditional UV', 'conditional frame'], true) ? 'conditional' : null,
            match ($failure) {
                'wrong implicit host' => null,
                'uppercase RP ID' => strtoupper(Fixture::RP_ID),
                default => Fixture::RP_ID,
            }
        );
        $flags = match ($failure) {
            'missing UP' => AuthenticatorData::FLAG_UV,
            'conditional UV' => 0,
            default => AuthenticatorData::FLAG_UV | AuthenticatorData::FLAG_UP,
        };
        $changes = match ($failure) {
            'wrong intent' => [
                'type' => 'webauthn.get',
            ],
            'unsolicited challenge' => [
                'challenge' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
            ],
            'topOrigin for same origin' => [
                'topOrigin' => Fixture::ORIGIN,
            ],
            'unexpected caller', 'related-origin context' => [
                'origin' => 'https://other.example.test',
            ],
            default => [],
        };
        $envelope = $fixture->registration($context, null, flags: $flags, clientChanges: $changes, rpId: $failure === 'wrong RP hash' ? 'other.test' : Fixture::RP_ID);
        if ($failure === 'attested ID mismatch') {
            $envelope['id'] = $envelope['rawId'] = 'AA';
        }
        match ($failure) {
            'missing payment extension' => $options->extensions = new AuthenticationExtensions(),
            'false isPayment' => $options->extensions['payment'] = [
                'isPayment' => false,
            ],
            'nonboolean isPayment' => $options->extensions['payment'] = [
                'isPayment' => 'true',
            ],
            'AppID exclusion' => $options->extensions['appidExclude'] = 'https://example.test/legacy',
            'authentication-only option' => $options->extensions['payment'] = [
                'isPayment' => true,
                'rpId' => Fixture::RP_ID,
            ],
            'downgraded UV' => $options->authenticatorSelection->userVerification = 'preferred',
            'wrong attachment' => $options->authenticatorSelection->authenticatorAttachment = 'cross-platform',
            'wrong resident key setting' => $options->authenticatorSelection->residentKey = 'discouraged',
            'invalid mediation' => $options->mediation = 'silent',
            'invalid BBK preferences' => $options->extensions['payment'] = [
                'isPayment' => true,
                'browserBoundPubKeyCredParams' => null,
            ],
            default => null,
        };
        $credential = $this->parse($envelope);
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        try {
            $verifier->register($credential, $options, $host, $context);
            static::fail('Registration returned a credential for ' . $failure);
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('SPC registration verification failed.', $exception->getMessage());
            static::assertStringContainsString($reason, $exception->getPrevious()?->getMessage() ?? '');
        }
    }

    public static function invalidRegistration(): iterable
    {
        foreach ([
            'wrong intent' => 'Expected an SPC registration response',
            'missing payment extension' => 'issued options must enable SPC',
            'false isPayment' => 'Invalid issued SPC options',
            'nonboolean isPayment' => 'Invalid issued SPC options',
            'AppID exclusion' => 'does not use AppID',
            'authentication-only option' => 'Invalid SPC registration payment input',
            'downgraded UV' => 'authenticator selection',
            'wrong attachment' => 'authenticator selection',
            'wrong resident key setting' => 'authenticator selection',
            'invalid mediation' => 'registration mediation',
            'invalid BBK preferences' => 'list of SPC browser-bound algorithms',
            'missing UP' => 'User was not present',
            'conditional UV' => 'User authentication required',
            'conditional frame' => 'must be same-origin',
            'frame without validator' => 'no TopOriginValidator',
            'empty account handle' => 'user entity',
            'attested ID mismatch' => 'credential ID',
            'too long credential ID' => 'credential ID',
            'wrong RP hash' => 'rpId hash mismatch',
            'unsolicited challenge' => 'challenge',
            'unexpected caller' => 'caller or framing',
            'topOrigin for same origin' => 'top origin',
            'related-origin context' => 'caller or framing',
            'wrong implicit host' => 'implicit registration RP ID',
            'uppercase RP ID' => 'RP ID must be a lowercase domain',
        ] as $case => $reason) {
            yield $case => [$case, $reason];
        }
    }

    #[Test]
    #[DataProvider('invalidPayments')]
    public function rejectsMismatchedPaymentIdentityAndIntent(string $failure, string $reason): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        if (in_array($failure, ['third-party extras', 'subdomain extras', 'nondefault port extras'], true)) {
            $context = Fixture::context(match ($failure) {
                'subdomain extras' => 'https://sub.' . Fixture::RP_ID,
                'nondefault port extras' => Fixture::ORIGIN . ':8443',
                default => Fixture::MERCHANT,
            });
            $this->factory->setAllowedOrigins([$context->origin]);
        }
        if (in_array($failure, ['missing WebAuthn topOrigin', 'wrong WebAuthn topOrigin', 'unapproved top origin'], true)) {
            $context = Fixture::context(top: Fixture::MERCHANT, cross: true);
            $this->factory->enableTopOriginValidator(new HostTopOriginValidator(
                $failure === 'unapproved top origin' ? Fixture::ORIGIN : Fixture::MERCHANT
            ));
        }
        if ($failure === 'wrong WebAuthn topOrigin') {
            $this->factory->enableTopOriginValidator(new HostTopOriginValidator(Fixture::ORIGIN));
        }
        $record = $fixture->record();
        $options = $fixture->paymentOptions($context);
        $terms = Fixture::terms($context);
        $changes = match ($failure) {
            'wrong payment type' => [
                'type' => 'webauthn.get',
            ],
            'wrong challenge' => [
                'challenge' => Base64UrlSafe::encodeUnpadded(random_bytes(32)),
            ],
            'wrong caller' => [
                'origin' => Fixture::MERCHANT,
            ],
            'wrong framing' => [
                'crossOrigin' => true,
            ],
            'unexpected topOrigin', 'wrong WebAuthn topOrigin' => [
                'topOrigin' => Fixture::ORIGIN,
            ],
            default => [],
        };
        if ($failure === 'wrong signed top origin') {
            $terms['topOrigin'] = Fixture::MERCHANT;
        }
        $envelope = $fixture->payment(
            $context,
            $terms,
            flags: match ($failure) {
                'missing UP' => AuthenticatorData::FLAG_UV,
                'missing UV' => AuthenticatorData::FLAG_UP,
                default => AuthenticatorData::FLAG_UP | AuthenticatorData::FLAG_UV,
            },
            clientChanges: $changes,
            rpId: $failure === 'wrong RP hash' ? 'other.example.test' : Fixture::RP_ID,
        );
        if ($failure === 'missing WebAuthn topOrigin') {
            $raw = Base64UrlSafe::decodeNoPadding($envelope['response']['clientDataJSON']);
            $fields = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
            unset($fields['topOrigin']);
            $envelope['response']['clientDataJSON'] = Base64UrlSafe::encodeUnpadded(json_encode($fields, JSON_THROW_ON_ERROR));
        }
        match ($failure) {
            'third-party extras', 'subdomain extras', 'nondefault port extras' => $options->extensions['credProps'] = true,
            'empty issued list' => $options->allowCredentials = [],
            'empty issued ID' => $options->allowCredentials = [new PublicKeyCredentialDescriptor(
                PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                '',
            )],
            'wrong issued credential type' => $options->allowCredentials = [new PublicKeyCredentialDescriptor('other', $fixture->credentialId)],
            'unissued ID' => $options->allowCredentials = [new PublicKeyCredentialDescriptor(
                PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                'different',
            )],
            'wrong record ID' => $record->publicKeyCredentialId = 'different',
            'wrong record RP ID' => $record->rpId = 'other.example.test',
            'wrong record type' => $record->type = 'other',
            'empty record handle' => $record->userHandle = '',
            'wrong response handle' => $envelope['response']['userHandle'] = Base64UrlSafe::encodeUnpadded('other'),
            'missing response handle for unknown account' => $envelope['response']['userHandle'] = null,
            'missing RP ID' => $options->rpId = null,
            'downgraded UV' => $options->userVerification = 'preferred',
            'wrong activation' => $options->extensions['payment'] = [
                'isPayment' => false,
            ],
            'registration intent' => $options->extensions['payment'] = PaymentExtension::register(),
            'AppID' => $options->extensions['appid'] = 'https://example.test/legacy',
            default => null,
        };
        try {
            $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->verifyPayment(
                $record,
                $this->parse($envelope),
                $options,
                'rp-service.example.test',
                match ($failure) {
                    'wrong issued account' => 'other',
                    'missing response handle for unknown account' => null,
                    default => $fixture->handle,
                },
                $context,
            );
            static::fail('Payment was verified for ' . $failure);
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('SPC payment verification failed.', $exception->getMessage());
            static::assertStringContainsString($reason, $exception->getPrevious()?->getMessage() ?? '');
            static::assertSame(1, $record->counter);
        }
    }

    public static function invalidPayments(): iterable
    {
        foreach ([
            'wrong payment type' => 'Expected an SPC payment assertion',
            'wrong activation' => 'Invalid issued SPC options',
            'registration intent' => 'requires a payee',
            'wrong challenge' => 'challenge',
            'wrong caller' => 'caller or framing',
            'wrong framing' => 'caller or framing',
            'unexpected topOrigin' => 'top origin',
            'wrong signed top origin' => 'scope does not match',
            'missing WebAuthn topOrigin' => 'top origin',
            'wrong WebAuthn topOrigin' => 'top origin',
            'unapproved top origin' => 'top origin does not correspond',
            'third-party extras' => 'cannot use extra extensions',
            'subdomain extras' => 'cannot use extra extensions',
            'nondefault port extras' => 'cannot use extra extensions',
            'empty issued list' => 'credential list is empty',
            'empty issued ID' => 'credential list is invalid',
            'wrong issued credential type' => 'credential list is invalid',
            'unissued ID' => 'not allowed',
            'wrong record RP ID' => 'credential or account',
            'wrong record type' => 'credential or account',
            'empty record handle' => 'credential or account',
            'wrong record ID' => 'credential or account',
            'wrong response handle' => 'user handle',
            'wrong issued account' => 'user handle',
            'missing response handle for unknown account' => 'user handle',
            'missing RP ID' => 'scope or UV',
            'downgraded UV' => 'scope or UV',
            'missing UV' => 'User authentication required',
            'missing UP' => 'User was not present',
            'wrong RP hash' => 'rpId hash mismatch',
            'AppID' => 'does not use AppID',
        ] as $case => $reason) {
            yield $case => [$case, $reason];
        }
    }

    #[Test]
    #[DataProvider('expiry')]
    public function enforcesIndependentServerDeadline(bool $register, int $seconds): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $clock = new MockClock('@' . ($context->expiresAt + $seconds));
        $verifier = $this->factory->spcVerifier($clock);
        if ($seconds >= 0) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
        }
        $result = $register
            ? $verifier->register($this->parse($fixture->registration($context)), $fixture->registrationOptions(), Fixture::RP_ID, $context)
            : $verifier->verifyPayment($fixture->record(), $this->parse($fixture->payment($context)), $fixture->paymentOptions($context), Fixture::RP_ID, null, $context);
        static::assertSame($register ? true : null, $result->registrationPaymentPresent);
    }

    public static function expiry(): iterable
    {
        foreach ([
            'registration' => true,
            'payment' => false,
        ] as $label => $registration) {
            yield $label . ' before' => [$registration, -1];
            yield $label . ' at' => [$registration, 0];
            yield $label . ' after' => [$registration, 1];
        }
    }

    #[Test]
    #[DataProvider('timeouts')]
    public function enforcesIssuedTimeoutAndChallenge(?int $timeout, ?string $challenge, bool $valid): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $options = $fixture->paymentOptions($context);
        $options->timeout = $timeout;
        $options->challenge = $challenge ?? $options->challenge;
        if (! $valid) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
        }
        $result = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->verifyPayment(
            $fixture->record(),
            $this->parse($fixture->payment($context)),
            $options,
            Fixture::RP_ID,
            null,
            $context,
        );

        static::assertSame(2, $result->credentialRecord->counter);
    }

    public static function timeouts(): iterable
    {
        foreach ([null, 1, 300000, 3600000, 0, -1, 3600001] as $timeout) {
            yield 'timeout ' . ($timeout ?? 'omitted') => [$timeout, null, $timeout === null || ($timeout > 0 && $timeout <= 3600000)];
        }
        yield 'missing challenge' => [null, '', false];
        yield 'short challenge' => [null, '123456789012345', false];
    }

    #[Test]
    public function rejectsAuthenticatorPaymentOutputEvenWithoutAConfiguredExtensionHandler(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $extensions = (string) MapObject::create()->add(TextStringObject::create('payment'), MapObject::create());
        $credential = $this->parse($fixture->payment(
            $context,
            flags: AuthenticatorData::FLAG_UP | AuthenticatorData::FLAG_UV | AuthenticatorData::FLAG_ED,
            extensions: $extensions,
        ));
        try {
            $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->verifyPayment(
                $fixture->record(),
                $credential,
                $fixture->paymentOptions($context),
                Fixture::RP_ID,
                null,
                $context
            );
            static::fail('The verifier accepted an SPC authenticator extension output.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertStringContainsString('authenticator extension outputs', $exception->getPrevious()?->getMessage() ?? '');
        }
    }

    #[Test]
    public function retainsTheOriginalCollectorAndIsolatesSignedTermsAcrossCalls(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $collector = $this->createMock(ClientDataCollector::class);
        $collector->method('supportedTypes')->willReturn(['webauthn.get', 'payment.get', 'webauthn.create']);
        $collector->expects(static::once())->method('verifyCollectedClientData')->willReturnCallback(
            [new PaymentClientDataCollector(), 'verifyCollectedClientData']
        );
        $this->factory->setClientDataCollectorManager(new ClientDataCollectorManager([$collector]));
        $dispatcher = static::createStub(EventDispatcherInterface::class);
        $successes = [];
        $dispatcher->method('dispatch')->willReturnCallback(static function (object $event) use (&$successes): object {
            if ($event instanceof AuthenticatorAssertionResponseValidationSucceededEvent) {
                $successes[] = $event;
            }
            return $event;
        });
        $this->factory->setEventDispatcher($dispatcher);
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $credential = $this->parse($fixture->payment($context));
        static::assertNull($verifier->verifyPayment($fixture->record(), $credential, $fixture->paymentOptions($context), Fixture::RP_ID, null, $context)->registrationPaymentPresent);
        $legacyTerms = Fixture::terms($context);
        $legacyTerms['rp'] = Fixture::RP_ID;
        $legacyCredential = $this->serializer->deserialize(
            json_encode($fixture->payment($context, $legacyTerms), JSON_THROW_ON_ERROR),
            PublicKeyCredential::class,
            'json',
        );
        static::assertInstanceOf(AuthenticatorAssertionResponse::class, $legacyCredential->response);
        $legacyRecord = AuthenticatorAssertionResponseValidator::create($this->factory->requestCeremony())->check(
            $fixture->record(),
            $legacyCredential->response,
            $fixture->paymentOptions($context),
            Fixture::RP_ID,
            null,
        );
        static::assertSame(2, $legacyRecord->counter);
        static::assertTrue($verifier->register($this->parse($fixture->registration($context)), $fixture->registrationOptions(), Fixture::RP_ID, $context)->registrationPaymentPresent);
        $second = [
            'total' => [
                'currency' => 'USD',
                'value' => '0.00',
            ],
            'instrument' => Fixture::terms($context)['instrument'] + [
                'iconMustBeShown' => false,
            ],
        ];
        $secondOptions = $fixture->paymentOptions($context, $second);
        $signed = array_replace(Fixture::terms($context), $second);
        $signed['instrument']['icon'] = '';
        unset($signed['instrument']['iconMustBeShown']);
        $secondCredential = $this->parse($fixture->payment($context, $signed));
        static::assertSame(2, $verifier->verifyPayment($fixture->record(), $secondCredential, $secondOptions, Fixture::RP_ID, null, $context)->credentialRecord->counter);

        $incomplete = clone $secondOptions;
        $incomplete->extensions = AuthenticationExtensions::create([PaymentExtension::register()]);
        try {
            $verifier->verifyPayment($fixture->record(), $secondCredential, $incomplete, Fixture::RP_ID, null, $context);
            static::fail('An incomplete stored map was accepted.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertStringContainsString('requires a payee', $exception->getPrevious()?->getMessage() ?? '');
        }
        static::assertCount(2, $successes);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $verifier->verifyPayment($fixture->record(), $credential, $secondOptions, Fixture::RP_ID, null, $context);
    }

    #[Test]
    public function snapshotsFactoryConfigurationWhenCreatingTheVerifier(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $this->factory->setAllowedOrigins([Fixture::ORIGIN]);
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $this->factory->setAllowedOrigins([Fixture::MERCHANT]);
        $credential = $this->parse($fixture->payment($context));
        $options = $fixture->paymentOptions($context);
        static::assertSame(2, $verifier->verifyPayment($fixture->record(), $credential, $options, Fixture::RP_ID, null, $context)->credentialRecord->counter);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->verifyPayment(
            $fixture->record(),
            $credential,
            $options,
            Fixture::RP_ID,
            null,
            $context,
        );
    }

    #[Test]
    public function keepsLogsScopedAndRedactedIncludingCounterFailures(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $counterLogger = new SpcTestLogger();
        $this->factory->setCounterChecker(new ThrowExceptionIfInvalid($counterLogger));
        $first = new SpcTestLogger();
        $second = new SpcTestLogger();
        $third = new SpcTestLogger();
        $original = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $original->setLogger($first);
        $sibling = clone $original;
        $other = clone $original;
        $original->setLogger($second);
        $other->setLogger($third);

        $record = $fixture->record();
        $options = $fixture->paymentOptions($context);
        $original->verifyPayment($record, $this->parse($fixture->payment($context)), $options, Fixture::RP_ID, null, $context);
        $sibling->register($this->parse($fixture->registration($context, null)), $fixture->registrationOptions(), Fixture::RP_ID, $context);
        try {
            $other->verifyPayment($record, $this->parse($fixture->payment($context, counter: 1)), $options, Fixture::RP_ID, null, $context);
            static::fail('The verifier accepted a falling counter.');
        } catch (CounterException) {
            static::assertSame(2, $record->counter);
        }
        static::assertSame([['SPC payment verified.', [
            'phase' => 'payment',
            'outcome' => 'verified',
        ]]], $second->entries);
        static::assertSame([['SPC registration eligibility unconfirmed.', [
            'phase' => 'registration',
            'outcome' => 'unconfirmed',
        ]]], $first->entries);
        static::assertSame([['SPC payment rejected.', [
            'phase' => 'payment',
            'outcome' => 'rejected',
        ]]], $third->entries);
        static::assertSame([], $counterLogger->entries);

        $ordinary = $this->parse($fixture->payment($context, counter: 1, clientChanges: [
            'type' => 'webauthn.get',
        ]))->credential->response;
        static::assertInstanceOf(AuthenticatorAssertionResponse::class, $ordinary);
        $options->extensions = new AuthenticationExtensions();
        try {
            AuthenticatorAssertionResponseValidator::create($this->factory->requestCeremony())->check(
                $record,
                $ordinary,
                $options,
                Fixture::RP_ID,
                null
            );
            static::fail('The legacy verifier accepted a falling counter.');
        } catch (CounterException) {
            static::assertCount(1, $counterLogger->entries);
            static::assertNotSame([], $counterLogger->entries[0][1]);
        }
    }

    #[Test]
    public function rejectsChangesToExtensionOutputsAfterParsing(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $parsed = $this->parse($fixture->registration($context, withProof: true));
        $extensions = $parsed->credential->response->clientExtensionResults;
        static::assertNotNull($extensions);
        unset($extensions['payment']);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
            $parsed,
            $fixture->registrationOptions(),
            Fixture::RP_ID,
            $context
        );
    }

    #[Test]
    public function refusesAChangedAttestationStatementAfterParsing(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $credential = $this->parse($fixture->registration($context));
        $response = $credential->credential->response;
        static::assertInstanceOf(AuthenticatorAttestationResponse::class, $response);
        $response->attestationObject->attStmt = AttestationStatement::createNone('none', [], EmptyTrustPath::create());

        try {
            $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
                $credential,
                $fixture->registrationOptions(),
                Fixture::RP_ID,
                $context,
            );
            static::fail('The verifier accepted edited attestation evidence.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('The parsed SPC credential was modified.', $exception->getPrevious()?->getMessage());
        }
    }

    #[Test]
    public function replaysTheSharedBrowserBoundRegistrationFixture(): void
    {
        $contents = file_get_contents(SpcRegistrationFixture::PATH);
        $contents !== false || throw new LogicException('Missing registration fixture.');
        $data = json_decode($contents, true, flags: JSON_THROW_ON_ERROR);
        SpcRegistrationFixture::verify($data);
        $credential = $this->parse($data['credential']);
        $context = new SpcContext('https://localhost', 'https://localhost', false, Fixture::EXPIRY);
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        foreach ($data['options'] as $serialized) {
            $options = $this->serializer->deserialize(json_encode($serialized, JSON_THROW_ON_ERROR), PublicKeyCredentialCreationOptions::class, 'json');
            $result = $verifier->register($credential, $options, 'localhost', $context);
            static::assertTrue($result->registrationPaymentPresent);
            static::assertTrue($result->registrationPaymentVerified);
        }
    }

    #[Test]
    #[DataProvider('registrationBoundaries')]
    public function verifiesPlatformRegistrationAtTheSupportedBoundaries(int $idLength, int $handleLength, bool $frame): void
    {
        $fixture = new Fixture(random_bytes($idLength), random_bytes($handleLength));
        $context = $frame ? Fixture::context(top: Fixture::MERCHANT, cross: true) : Fixture::context();
        $this->factory->enableTopOriginValidator(new HostTopOriginValidator($context->topOrigin));
        $result = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
            $this->parse($fixture->registration($context)),
            $fixture->registrationOptions(rpId: $frame ? Fixture::RP_ID : null),
            Fixture::RP_ID,
            $context,
        );

        static::assertSame($fixture->credentialId, $result->credentialRecord->publicKeyCredentialId);
        static::assertSame($fixture->handle, $result->credentialRecord->userHandle);
        static::assertSame(Fixture::RP_ID, $result->credentialRecord->rpId);
        static::assertTrue($result->registrationPaymentPresent);
    }

    public static function registrationBoundaries(): iterable
    {
        yield 'top-level implicit RP and minimum IDs' => [1, 1, false];
        yield 'permitted iframe and maximum IDs' => [1023, 64, true];
    }

    #[Test]
    #[DataProvider('registrationNames')]
    public function requiresBothRegistrationNames(string $emptyField): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $options = json_decode($this->serializer->serialize($fixture->registrationOptions(), 'json'), true, flags: JSON_THROW_ON_ERROR);
        $options['user'][$emptyField] = '';
        $issuedOptions = $this->serializer->deserialize(json_encode($options, JSON_THROW_ON_ERROR), PublicKeyCredentialCreationOptions::class, 'json');

        try {
            $this->factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
                $this->parse($fixture->registration($context)),
                $issuedOptions,
                Fixture::RP_ID,
                $context,
            );
            static::fail('Registration returned a credential without both account names.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('SPC registration verification failed.', $exception->getMessage());
            static::assertSame('Invalid SPC registration user entity.', $exception->getPrevious()?->getMessage());
        }
    }

    public static function registrationNames(): iterable
    {
        yield 'empty name' => ['name'];
        yield 'empty display name' => ['displayName'];
    }

    #[Test]
    public function rejectsA65ByteHandleWhenLoadingIssuedRegistrationOptions(): void
    {
        $fixture = new Fixture();
        $options = json_decode($this->serializer->serialize($fixture->registrationOptions(), 'json'), true, flags: JSON_THROW_ON_ERROR);
        $options['user']['id'] = Base64UrlSafe::encodeUnpadded(str_repeat("\xA5", 65));

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('User ID max length is 64 bytes');
        $this->serializer->deserialize(json_encode($options, JSON_THROW_ON_ERROR), PublicKeyCredentialCreationOptions::class, 'json');
    }

    #[Test]
    #[DataProvider('nonIntegerTimeouts')]
    public function rejectsNonIntegerTimeoutsWhenLoadingIssuedOptions(bool $registration, mixed $timeout): void
    {
        $fixture = new Fixture();
        $options = $registration ? $fixture->registrationOptions() : $fixture->paymentOptions(Fixture::context());
        $payload = json_decode($this->serializer->serialize($options, 'json'), true, flags: JSON_THROW_ON_ERROR);
        $payload['timeout'] = $timeout;

        $this->expectException(TypeError::class);
        $this->serializer->deserialize(json_encode($payload, JSON_THROW_ON_ERROR), $options::class, 'json');
    }

    public static function nonIntegerTimeouts(): iterable
    {
        foreach ([
            'registration' => true,
            'payment' => false,
        ] as $ceremony => $registration) {
            yield $ceremony . ' numeric string' => [$registration, '300000'];
            yield $ceremony . ' fractional number' => [$registration, 300000.5];
            yield $ceremony . ' boolean' => [$registration, true];
        }
    }

    #[Test]
    public function supportsAnIdentifiedAccountWithOmittedOrNullHandleAndAPrescopedLegacyRecord(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $verifier = $this->factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $envelope = $fixture->payment($context);
        $envelope['response']['userHandle'] = null;
        $record = $fixture->record();
        $record->rpId = null;
        $options = $fixture->paymentOptions($context);
        static::assertSame(2, $verifier->verifyPayment($record, $this->parse($envelope), $options, Fixture::RP_ID, $fixture->handle, $context)->credentialRecord->counter);
        unset($envelope['response']['userHandle']);
        static::assertSame(2, $verifier->verifyPayment($fixture->record(), $this->parse($envelope), $options, Fixture::RP_ID, $fixture->handle, $context)->credentialRecord->counter);
        $envelope['response']['userHandle'] = '';
        $this->expectException(InvalidDataException::class);
        $this->parse($envelope);
    }

    private function parse(array $envelope): SpcCredential
    {
        return SpcCredential::fromJson(json_encode($envelope, JSON_THROW_ON_ERROR), $this->serializer);
    }
}

/**
 * @internal
 */
final class SpcTestLogger extends AbstractLogger
{
    public array $entries = [];

    /**
     * The parameter is deliberately untyped so that the fixture stays compatible with psr/log 1.x, 2.x and 3.x, which
     * do not declare the same signature.
     *
     * @param string|Stringable $message
     */
    public function log($level, $message, array $context = []): void
    {
        $this->entries[] = [(string) $message, $context];
    }
}
