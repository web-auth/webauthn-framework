<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\SecurePaymentConfirmation;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\Exception\InvalidDataException;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\SecurePaymentConfirmation\PaymentCredentialInstrument;
use Webauthn\SecurePaymentConfirmation\PaymentCurrencyAmount;
use Webauthn\SecurePaymentConfirmation\PaymentEntityLogo;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcPaymentInput;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * @internal
 */
final class SpcPaymentInputTest extends TestCase
{
    #[Test]
    public function encodesExactFieldsWithTypedAndPlainInput(): void
    {
        $map = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        $map['topOrigin'] = 'HTTPS://PAYMENT.EXAMPLE.TEST:443';
        $map['total'] = PaymentCurrencyAmount::create('USD', '0.00');
        $map['instrument'] = PaymentCredentialInstrument::create('Card', SpcCeremonyFixture::ICON, false);
        $map['paymentEntitiesLogos'] = [
            PaymentEntityLogo::create(SpcCeremonyFixture::ICON, 'Network'),
            PaymentEntityLogo::create('https://images.example.test/b.svg', 'Bank'),
        ];
        $map['browserBoundPubKeyCredParams'] = [
            PublicKeyCredentialParameters::createPk(-7),
            PublicKeyCredentialParameters::createPk(-257),
        ];
        $expected = [
            'isPayment' => true,
            'rpId' => SpcCeremonyFixture::RP_ID,
            'topOrigin' => SpcCeremonyFixture::ORIGIN,
            'total' => [
                'currency' => 'USD',
                'value' => '0.00',
            ],
            'instrument' => [
                'displayName' => 'Card',
                'icon' => SpcCeremonyFixture::ICON,
                'iconMustBeShown' => false,
            ],
            'payeeName' => 'Example Café',
            'paymentEntitiesLogos' => [
                [
                    'url' => SpcCeremonyFixture::ICON,
                    'label' => 'Network',
                ],
                [
                    'url' => 'https://images.example.test/b.svg',
                    'label' => 'Bank',
                ],
            ],
            'browserBoundPubKeyCredParams' => [
                [
                    'type' => 'public-key',
                    'alg' => -7,
                ],
                [
                    'type' => 'public-key',
                    'alg' => -257,
                ],
            ],
        ];

        $extension = SpcPaymentInput::fromArray($map)->toExtension();
        static::assertSame('payment', $extension->name);
        static::assertSame($expected, $extension->value);
        static::assertSame($expected, SpcPaymentInput::fromArray($expected)->toExtension()->value);
    }

    #[Test]
    public function keepsDetailsFromATypedPaymentInstrument(): void
    {
        $terms = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        $terms['instrument'] = PaymentCredentialInstrument::create('Card', SpcCeremonyFixture::ICON, false, 'Ending in 1234');

        $extension = SpcPaymentInput::fromArray($terms)->toExtension();

        static::assertSame([
            'displayName' => 'Card',
            'icon' => SpcCeremonyFixture::ICON,
            'iconMustBeShown' => false,
            'details' => 'Ending in 1234',
        ], $extension->value['instrument']);
    }

    #[Test]
    #[DataProvider('payees')]
    public function preservesExactlyTheIssuedPayeeFields(array $payee, array $expected): void
    {
        $map = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        unset($map['payeeName']);
        $map['total'] = [
            'currency' => 'uSd',
            'value' => '0',
        ];
        $extension = SpcPaymentInput::fromArray($map + $payee)->toExtension()->value;

        static::assertSame([
            'isPayment' => true,
            'rpId' => SpcCeremonyFixture::RP_ID,
            'topOrigin' => SpcCeremonyFixture::ORIGIN,
            'total' => [
                'currency' => 'USD',
                'value' => '0',
            ],
            'instrument' => $map['instrument'] + [
                'iconMustBeShown' => true,
            ],
        ] + $expected, $extension);
    }

    public static function payees(): iterable
    {
        yield 'name only' => [[
            'payeeName' => 'Store',
        ], [
            'payeeName' => 'Store',
        ]];
        yield 'origin only' => [
            [
                'payeeOrigin' => 'HTTPS://STORE.EXAMPLE.TEST:0443',
            ],
            [
                'payeeOrigin' => 'https://store.example.test',
            ],
        ];
        yield 'both and nondefault port' => [
            [
                'payeeName' => 'Store',
                'payeeOrigin' => 'https://STORE.EXAMPLE.TEST:8443',
            ],
            [
                'payeeName' => 'Store',
                'payeeOrigin' => 'https://store.example.test:8443',
            ],
        ];
    }

    #[Test]
    #[DataProvider('invalidFields')]
    public function rejectsInvalidIssuanceFields(string $field, mixed $value): void
    {
        $map = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        $map[$field] = $value;
        $this->expectException(InvalidDataException::class);

        SpcPaymentInput::fromArray($map);
    }

    public static function invalidFields(): iterable
    {
        foreach ([null, '', 'https://example.test', 'example.test:443', 'example.test/path', '127.0.0.1', '0X7F000001', 'foo..test', 'bad test', 'Example.test'] as $value) {
            yield 'rpId ' . json_encode($value) => ['rpId', $value];
        }
        foreach ([null, '', 5, 'http://example.test', 'https://example.test/path', 'https://u@example.test', 'https://[:::1]', 'https://example.test:65536'] as $value) {
            yield 'payeeOrigin ' . json_encode($value) => ['payeeOrigin', $value];
        }
        foreach ([null, '', 0, []] as $value) {
            yield 'payeeName ' . json_encode($value) => ['payeeName', $value];
        }
        foreach (['-0', '-0.00', '1e3', '.1', '0.', ' 0', "0\n", 0, null] as $value) {
            yield 'total ' . json_encode($value) => [
                'total', [
                    'currency' => 'USD',
                    'value' => $value,
                ]];
        }
        foreach (['US', 'USDD', 'A1A', "USD\n", null] as $currency) {
            yield 'currency ' . json_encode($currency) => [
                'total', [
                    'currency' => $currency,
                    'value' => '0.00',
                ]];
        }
        foreach (['', '/card.png', 'ftp://assets.example.test/card.png', 'https://user@assets.example.test/card.png', 'data:image/png', 'data:image/png,%X0'] as $url) {
            yield 'icon ' . $url => [
                'instrument', [
                    'displayName' => 'Card',
                    'icon' => $url,
                ]];
        }
        yield 'empty logo URL' => [
            'paymentEntitiesLogos', [[
                'url' => '',
                'label' => 'Network',
            ]]];
        yield 'HTTP logo URL' => [
            'paymentEntitiesLogos', [[
                'url' => 'http://assets.example.test/network.png',
                'label' => 'Network',
            ]]];
        yield 'empty logo label' => [
            'paymentEntitiesLogos', [[
                'url' => SpcCeremonyFixture::ICON,
                'label' => '',
            ]]];
        yield 'sparse logo list' => [
            'paymentEntitiesLogos', [
                1 => [
                    'url' => SpcCeremonyFixture::ICON,
                    'label' => 'Network',
                ],
            ]];
        yield 'null logo list' => ['paymentEntitiesLogos', null];
        yield 'string algorithm' => [
            'browserBoundPubKeyCredParams', [[
                'type' => PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                'alg' => '-7',
            ]]];
        yield 'wrong algorithm type' => [
            'browserBoundPubKeyCredParams', [[
                'type' => 'other',
                'alg' => -7,
            ]]];
        yield 'null algorithm list' => ['browserBoundPubKeyCredParams', null];
        yield 'sparse algorithm list' => [
            'browserBoundPubKeyCredParams', [
                1 => PublicKeyCredentialParameters::createPk(-7),
            ]];
        yield 'scalar instrument' => ['instrument', 'Card'];
        yield 'null icon flag' => [
            'instrument', [
                'displayName' => 'Card',
                'icon' => SpcCeremonyFixture::ICON,
                'iconMustBeShown' => null,
            ]];
        yield 'empty details' => [
            'instrument', [
                'displayName' => 'Card',
                'icon' => SpcCeremonyFixture::ICON,
                'details' => '',
            ]];
        yield 'null details' => [
            'instrument', [
                'displayName' => 'Card',
                'icon' => SpcCeremonyFixture::ICON,
                'details' => null,
            ]];
        yield 'false payment' => ['isPayment', false];
        yield 'truthy string payment' => ['isPayment', 'true'];
    }

    #[Test]
    #[DataProvider('unknownFields')]
    public function rejectsExtraFieldsInTrustedPaymentInput(array $changes, string $input): void
    {
        $map = array_replace_recursive(SpcCeremonyFixture::terms(SpcCeremonyFixture::context()), $changes);
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('Unknown field in SPC ' . $input . '.');

        SpcPaymentInput::fromArray($map);
    }

    public static function unknownFields(): iterable
    {
        yield 'misspelled payee name' => [[
            'payeeOrigin' => 'https://store.example.test',
            'payee_name' => 'Example payee',
        ], 'payment input'];
        yield 'unknown amount member' => [[
            'total' => [
                'label' => 'Total',
            ],
        ], 'total'];
        yield 'unknown instrument member' => [[
            'instrument' => [
                'iconRequired' => true,
            ],
        ], 'instrument'];
        yield 'unknown logo member' => [[
            'paymentEntitiesLogos' => [[
                'url' => 'https://store.example.test/logo.png',
                'label' => 'Store',
                'width' => 80,
            ]],
        ], 'logo'];
        yield 'unknown algorithm member' => [[
            'browserBoundPubKeyCredParams' => [[
                'type' => PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                'alg' => -7,
                'name' => 'ES256',
            ]],
        ], 'browser-bound algorithm'];
    }

    #[Test]
    public function requiresAtLeastOnePayee(): void
    {
        $terms = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        unset($terms['payeeName']);
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC requires a payee name or origin');

        SpcPaymentInput::fromArray($terms);
    }

    #[Test]
    #[DataProvider('imageUrls')]
    public function usesTheSameCanonicalUrlForIssuedIconsAndLogos(string $url, string $expected): void
    {
        $terms = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        $terms['instrument']['icon'] = $url;
        $terms['paymentEntitiesLogos'] = [[
            'url' => $url,
            'label' => 'Network',
        ]];
        $input = SpcPaymentInput::fromArray($terms);

        static::assertSame($expected, $input->instrument['icon']);
        static::assertSame($expected, $input->paymentEntitiesLogos[0]['url']);
        static::assertSame($input->toExtension()->value, SpcPaymentInput::fromArray($input->toExtension()->value)->toExtension()->value);
    }

    public static function imageUrls(): iterable
    {
        yield 'default HTTPS port and empty path' => ['HTTPS://ASSETS.EXAMPLE.TEST:443', 'https://assets.example.test/'];
        yield 'trailing parent segment' => ['https://ASSETS.EXAMPLE.TEST/a/..', 'https://assets.example.test/'];
        yield 'parent segment at the root and maximum port' => [
            'https://assets.example.test:65535/../i.png',
            'https://assets.example.test:65535/i.png',
        ];
        yield 'network query encodes apostrophe' => [
            "https://192.0.2.1/i.png?q=card's",
            'https://192.0.2.1/i.png?q=card%27s',
        ];
        yield 'data query preserves apostrophe' => ["data:image/png,AA?q=card's", "data:image/png,AA?q=card's"];
        yield 'path, query and fragment encode independently' => [
            'https://ASSETS.EXAMPLE.TEST/a^{b}?x=<x>#d`e',
            'https://assets.example.test/a%5E%7Bb%7D?x=%3Cx%3E#d%60e',
        ];
        yield 'IPv4-mapped IPv6' => ['https://[0:0:0:0:0:ffff:192.0.2.1]:443/i.png', 'https://[::ffff:c000:201]/i.png'];
        yield 'data URL scheme casing' => ['DATA:image/png;base64,AA==', 'data:image/png;base64,AA=='];
        yield 'data URL query and fragment' => [
            'data:image/svg+xml,%3Csvg%2F%3E?x=<x>#d`e',
            'data:image/svg+xml,%3Csvg%2F%3E?x=%3Cx%3E#d%60e',
        ];
        yield 'UTF-8 path and query' => [
            'https://xn--bcher-kva.example.test/café.svg?q=Č',
            'https://xn--bcher-kva.example.test/caf%C3%A9.svg?q=%C4%8C',
        ];
    }

    #[Test]
    public function permitsHttpForAnInstrumentIconAndRejectsItForAnIssuedLogo(): void
    {
        $url = 'http://ASSETS.EXAMPLE.TEST:80/a/%2e%2e/b/./c';
        $terms = SpcCeremonyFixture::terms(SpcCeremonyFixture::context());
        $terms['instrument']['icon'] = $url;
        static::assertSame('http://assets.example.test/b/c', SpcPaymentInput::fromArray($terms)->instrument['icon']);

        $terms['paymentEntitiesLogos'] = [PaymentEntityLogo::create($url, 'Network')];
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC logo URLs must use HTTPS or data URLs.');
        SpcPaymentInput::fromArray($terms);
    }

    #[Test]
    public function validatesAncestrySeparatelyFromCanonicalOrigins(): void
    {
        $context = new SpcContext('HTTPS://PAYMENT.EXAMPLE.TEST:443', SpcCeremonyFixture::ORIGIN, true, 10);
        static::assertSame(SpcCeremonyFixture::ORIGIN, $context->origin);
        static::assertTrue($context->crossOrigin);

        $this->expectException(InvalidDataException::class);
        new SpcContext(SpcCeremonyFixture::ORIGIN, SpcCeremonyFixture::MERCHANT, false, 10);
    }
}
