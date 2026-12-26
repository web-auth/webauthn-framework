<?php

declare(strict_types=1);

namespace Webauthn\Tests\Functional;

use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use const PHP_URL_HOST;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\HostTopOriginValidator;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\Tests\SpcCeremonyFixture;
use Webauthn\Tests\SpcFixtureSet;

/**
 * @internal
 */
final class SpcFixtureReplayTest extends TestCase
{
    #[Test]
    #[DataProvider('replayCases')]
    public function verifiesSharedSignedBytesAndProof(string $name, bool $corruptBbk, bool $requireBbk = false): void
    {
        ['specification' => $spec, 'payload' => $fixture] = (new SpcFixtureSet())->case($name);
        $serializer = SpcCeremonyFixture::serializer();
        $context = new SpcContext(...(array) $fixture->context);
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins([$context->origin]);
        $factory->enableTopOriginValidator(new HostTopOriginValidator($context->topOrigin));
        $factory->setAttestationStatementSupportManager(SpcCeremonyFixture::attestationSupport());
        $verifier = $factory->spcVerifier(new MockClock($fixture->verificationTime))->withRequiredBrowserBoundKey($requireBbk);
        $hasBrowserProof = isset($fixture->credential->clientExtensionResults->payment->browserBoundSignature);
        static::assertSame($spec->browserBoundProof, $hasBrowserProof);
        if (isset($spec->clientPaymentExtensionPresent)) {
            static::assertSame(
                $spec->clientPaymentExtensionPresent,
                isset($fixture->credential->clientExtensionResults->payment),
            );
        }
        if ($corruptBbk) {
            $fixture->credential->clientExtensionResults->payment->browserBoundSignature->signature = 'AA';
        }
        if ($corruptBbk || ($requireBbk && ! $spec->browserBoundProof)) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
            $this->expectExceptionMessage('SPC ' . $spec->ceremony . ' verification failed.');
        }
        $credential = SpcCredential::fromJson(json_encode($fixture->credential, JSON_THROW_ON_ERROR), $serializer);
        static::assertSame(
            $fixture->expectedClientDataJSON,
            Base64UrlSafe::encodeUnpadded($credential->credential->response->clientDataJSON->rawData)
        );
        $options = json_encode($fixture->options, JSON_THROW_ON_ERROR);
        if ($spec->ceremony === 'registration') {
            $result = $verifier->register(
                $credential,
                $serializer->deserialize($options, PublicKeyCredentialCreationOptions::class, 'json'),
                parse_url($context->origin, PHP_URL_HOST),
                $context,
            );
        } else {
            $record = $serializer->deserialize(
                json_encode($fixture->record, JSON_THROW_ON_ERROR),
                CredentialRecord::class,
                'json',
            );
            $result = $verifier->verifyPayment(
                $record,
                $credential,
                $serializer->deserialize($options, PublicKeyCredentialRequestOptions::class, 'json'),
                'api.example.test',
                null,
                $context,
            );
        }

        static::assertSame($fixture->credential->rawId, Base64UrlSafe::encodeUnpadded($result->credentialRecord->publicKeyCredentialId));
        static::assertSame($fixture->credentialPublicKey, Base64UrlSafe::encodeUnpadded($result->credentialRecord->credentialPublicKey));
        static::assertSame($spec->registrationPaymentPresent, $result->registrationPaymentPresent);
        static::assertSame($spec->registrationPaymentVerified, $result->registrationPaymentVerified);
        if (isset($fixture->browser)) {
            $clientData = $credential->credential->response->clientDataJSON;
            static::assertSame($context->crossOrigin, $clientData->crossOrigin);
            static::assertSame($context->crossOrigin ? $context->topOrigin : null, $clientData->topOrigin);
            if ($spec->ceremony === 'registration') {
                static::assertSame($spec->registrationPaymentPresent, $clientData->has('payment'));
            } else {
                $signedPayment = $clientData->get('payment');
                static::assertSame($context->topOrigin, $signedPayment['topOrigin']);
                static::assertSame($fixture->expectedSignedIcon, $signedPayment['instrument']['icon']);
                static::assertArrayNotHasKey('iconMustBeShown', $signedPayment['instrument']);
            }
        }
    }

    public static function replayCases(): iterable
    {
        yield 'packed self-attestation' => ['packed-registration', false];
        yield 'cross-origin payment' => ['payment-assertion', false];
        yield 'packed self-attestation with corrupt browser proof' => ['packed-registration', true];
        yield 'cross-origin payment with corrupt browser proof' => ['payment-assertion', true];
        yield 'Chrome top-level registration' => ['chrome-top-level-registration', false];
        yield 'Chrome iframe registration' => ['chrome-iframe-registration', false];
        yield 'Chrome top-level payment with a required icon' => ['chrome-top-level-payment', false];
        yield 'Chrome iframe payment with a failed optional image' => ['chrome-iframe-payment', false];
        foreach (['packed-registration', 'payment-assertion', 'chrome-top-level-registration', 'chrome-iframe-registration', 'chrome-top-level-payment', 'chrome-iframe-payment'] as $name) {
            yield $name . ' with required proof' => [$name, false, true];
        }
        yield 'bad proof still fails in required mode' => ['payment-assertion', true, true];
    }

    #[Test]
    public function verifiesTheOriginalFixtureIsInTheManifest(): void
    {
        ['specification' => $spec, 'payload' => $fixture] = (new SpcFixtureSet())->case('registration-with-bbk');
        static::assertSame('registration', $spec->ceremony);
        static::assertTrue($spec->registrationPaymentPresent);
        static::assertTrue($spec->registrationPaymentVerified);
        static::assertTrue($fixture->options->default->extensions->payment->isPayment);
    }
}
