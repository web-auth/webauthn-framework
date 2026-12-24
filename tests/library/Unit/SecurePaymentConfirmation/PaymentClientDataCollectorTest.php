<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\SecurePaymentConfirmation;

use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\ClientDataCollector\PaymentClientDataCollector;
use Webauthn\CollectedClientData;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\PaymentCredentialInstrument;
use Webauthn\SecurePaymentConfirmation\PaymentCurrencyAmount;
use Webauthn\SecurePaymentConfirmation\PaymentEntityLogo;
use Webauthn\Tests\AbstractTestCase;

/**
 * @internal
 */
final class PaymentClientDataCollectorTest extends AbstractTestCase
{
    #[Test]
    public function supportsOnlyPaymentGet(): void
    {
        $collector = new PaymentClientDataCollector();
        static::assertSame(['payment.get'], $collector->supportedTypes());
    }

    #[Test]
    public function rejectsCreationCeremony(): void
    {
        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('"payment.get" client data type can only appear in an assertion');

        $this->collector()
            ->verifyCollectedClientData(
                $this->paymentClientData(),
                PublicKeyCredentialCreationOptions::create(
                    PublicKeyCredentialRpEntity::create(),
                    PublicKeyCredentialUserEntity::create('u', 'h', 'User'),
                    'challenge',
                ),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    #[Test]
    public function rejectsRequestWithoutPaymentExtension(): void
    {
        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('must include a "payment" extension');

        $this->collector()
            ->verifyCollectedClientData(
                $this->paymentClientData(),
                PublicKeyCredentialRequestOptions::create('challenge'),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    #[Test]
    public function rejectsClientDataWithoutPaymentField(): void
    {
        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('Expected signed SPC payment data.');

        $rawData = json_encode([
            'type' => 'payment.get',
            'challenge' => $this->b64('challenge'),
            'origin' => 'https://example.com',
        ], JSON_THROW_ON_ERROR);
        $clientData = CollectedClientData::create($rawData, json_decode($rawData, true));

        $this->collector()
            ->verifyCollectedClientData(
                $clientData,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    #[Test]
    public function acceptsMatchingInputAndSignedPayment(): void
    {
        $this->collector()
            ->verifyCollectedClientData(
                $this->paymentClientData(),
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
        $this->expectNotToPerformAssertions();
    }

    #[Test]
    public function detectsAmountTampering(): void
    {
        // The signed payload says $9999.00 even though the merchant requested $99.99 — the attack SPC is built to defeat.
        $tampered = $this->paymentClientData([
            'total' => [
                'currency' => 'USD',
                'value' => '9999.00',
            ],
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC payment total does not match.');

        $this->collector()
            ->verifyCollectedClientData(
                $tampered,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    #[Test]
    public function detectsRpIdTampering(): void
    {
        $tampered = $this->paymentClientData([
            'rpId' => 'evil.com',
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC payment scope does not match.');

        $this->collector()
            ->verifyCollectedClientData(
                $tampered,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    #[Test]
    public function detectsInstrumentTampering(): void
    {
        $tampered = $this->paymentClientData([
            'instrument' => [
                'displayName' => 'Attacker Card',
                'icon' => 'https://example.com/visa-icon.png',
            ],
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC instrument name does not match.');

        $this->collector()
            ->verifyCollectedClientData(
                $tampered,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    /**
     * A payee the options did not carry cannot appear in the signed data: `PaymentExtension::authenticate()` leaves an
     * omitted payee origin empty, and an empty value is no payee (SPC §9.1, payee "if any").
     */
    #[Test]
    public function rejectsASignedPayeeOriginTheOptionsDidNotCarry(): void
    {
        $options = $this->requestOptions($this->paymentExtension(payeeOrigin: ''));
        $tampered = $this->paymentClientData([
            'payeeOrigin' => 'https://attacker.example.com',
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC payeeOrigin does not match.');

        $this->collector()
            ->verifyCollectedClientData($tampered, $options, $this->fakeAssertionResponse(), 'example.com');
    }

    /**
     * The signed logos are the issued ones, in the same order (SPC §9.1).
     */
    #[Test]
    public function rejectsSignedLogosTheOptionsDidNotCarry(): void
    {
        $tampered = $this->paymentClientData([
            'paymentEntitiesLogos' => [[
                'url' => 'https://attacker.example.com/logo.png',
                'label' => 'Attacker Bank',
            ]],
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC payment logos do not match.');

        $this->collector()
            ->verifyCollectedClientData(
                $tampered,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    /**
     * The whole instrument is compared, its details included (SPC §9.1).
     */
    #[Test]
    public function rejectsInstrumentDetailsTampering(): void
    {
        $options = $this->requestOptions($this->paymentExtension(details: 'Debit card'));
        $tampered = $this->paymentClientData([
            'instrument' => [
                'displayName' => 'Visa •••• 1234',
                'icon' => 'https://example.com/visa-icon.png',
                'details' => 'Credit card',
            ],
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC details does not match.');

        $this->collector()
            ->verifyCollectedClientData($tampered, $options, $this->fakeAssertionResponse(), 'example.com');
    }

    /**
     * The signed RP ID is required: some implementations additionally send it as `rp`, which must then be the same
     * (SPC §5.2). An `rp` alone is no RP ID.
     */
    #[Test]
    public function rejectsASignedRpWithoutRpId(): void
    {
        $tampered = $this->paymentClientData([
            'rpId' => null,
            'rp' => 'example.com',
        ]);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The SPC payment scope does not match.');

        $this->collector()
            ->verifyCollectedClientData(
                $tampered,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    /**
     * An `rp` sent next to the same RP ID is accepted (SPC §5.2).
     */
    #[Test]
    public function acceptsASignedRpNextToTheSameRpId(): void
    {
        $clientData = $this->paymentClientData([
            'rp' => 'example.com',
        ]);

        $this->collector()
            ->verifyCollectedClientData(
                $clientData,
                $this->requestOptionsWithPayment(),
                $this->fakeAssertionResponse(),
                'example.com',
            );
        $this->expectNotToPerformAssertions();
    }

    /**
     * Options carrying the registration input of the extension (`PaymentExtension::register()`) describe no
     * transaction: no signed payment can match them.
     */
    #[Test]
    public function rejectsAPaymentAnsweringTheRegistrationInput(): void
    {
        $options = $this->requestOptions(PaymentExtension::register());

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('The "payment" extension input of the request options describes no transaction.');

        $this->collector()
            ->verifyCollectedClientData(
                $this->paymentClientData(),
                $options,
                $this->fakeAssertionResponse(),
                'example.com',
            );
    }

    /**
     * The empty payee origin `PaymentExtension::authenticate()` puts by default is no payee: a payment that signs none
     * is accepted.
     */
    #[Test]
    public function acceptsAPaymentWithoutPayeeOriginWhenTheOptionsLeftItEmpty(): void
    {
        $options = $this->requestOptions($this->paymentExtension(payeeOrigin: ''));
        $clientData = $this->paymentClientData([
            'payeeOrigin' => null,
        ]);

        $this->collector()
            ->verifyCollectedClientData($clientData, $options, $this->fakeAssertionResponse(), 'example.com');
        $this->expectNotToPerformAssertions();
    }

    /**
     * A logo the browser could not load or decode is signed with an empty URL, its label kept (SPC §4.9).
     */
    #[Test]
    public function acceptsALogoTheBrowserCouldNotLoad(): void
    {
        $options = $this->requestOptions($this->paymentExtension(logos: [
            PaymentEntityLogo::create('https://bank.example.com/logo.png', 'Example Bank'),
        ]));
        $clientData = $this->paymentClientData([
            'paymentEntitiesLogos' => [[
                'url' => '',
                'label' => 'Example Bank',
            ]],
        ]);

        $this->collector()
            ->verifyCollectedClientData($clientData, $options, $this->fakeAssertionResponse(), 'example.com');
        $this->expectNotToPerformAssertions();
    }

    /**
     * @param list<PaymentEntityLogo> $logos
     */
    private function paymentExtension(
        string $payeeOrigin = 'https://merchant.example.com',
        ?string $details = null,
        array $logos = [],
    ): AuthenticationExtension {
        return PaymentExtension::authenticate(
            'example.com',
            'https://merchant.example.com',
            PaymentCurrencyAmount::create('USD', '99.99'),
            PaymentCredentialInstrument::create('Visa •••• 1234', 'https://example.com/visa-icon.png', true, $details),
            'Merchant Store',
            $payeeOrigin,
            $logos,
        );
    }

    private function requestOptions(AuthenticationExtension $payment): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(
            'challenge',
            extensions: new AuthenticationExtensions([$payment]),
        );
    }

    private function collector(): PaymentClientDataCollector
    {
        return new PaymentClientDataCollector();
    }

    private function requestOptionsWithPayment(): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(
            'challenge',
            extensions: new AuthenticationExtensions([
                PaymentExtension::authenticate(
                    rpId: 'example.com',
                    topOrigin: 'https://merchant.example.com',
                    total: PaymentCurrencyAmount::create('USD', '99.99'),
                    instrument: PaymentCredentialInstrument::create(
                        'Visa •••• 1234',
                        'https://example.com/visa-icon.png',
                    ),
                    payeeName: 'Merchant Store',
                    payeeOrigin: 'https://merchant.example.com',
                ),
            ]),
        );
    }

    /**
     * @param array<string, mixed> $paymentOverrides
     */
    private function paymentClientData(array $paymentOverrides = []): CollectedClientData
    {
        $payment = array_merge([
            'rpId' => 'example.com',
            'topOrigin' => 'https://merchant.example.com',
            'total' => [
                'currency' => 'USD',
                'value' => '99.99',
            ],
            'instrument' => [
                'displayName' => 'Visa •••• 1234',
                'icon' => 'https://example.com/visa-icon.png',
            ],
            'payeeName' => 'Merchant Store',
            'payeeOrigin' => 'https://merchant.example.com',
        ], $paymentOverrides);
        $payment = array_filter($payment, static fn (mixed $value): bool => $value !== null);

        $rawData = json_encode([
            'type' => 'payment.get',
            'challenge' => $this->b64('challenge'),
            'origin' => 'https://example.com',
            'payment' => $payment,
        ], JSON_THROW_ON_ERROR);

        return CollectedClientData::create($rawData, json_decode($rawData, true));
    }

    private function fakeAssertionResponse(): AuthenticatorAssertionResponse
    {
        // The collector does not consult the assertion response itself — it
        // only inspects clientDataJSON.payment + the request options. A bare
        // mock keeps these tests focused on the collector's contract.
        return static::createStub(AuthenticatorAssertionResponse::class);
    }

    private function b64(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
