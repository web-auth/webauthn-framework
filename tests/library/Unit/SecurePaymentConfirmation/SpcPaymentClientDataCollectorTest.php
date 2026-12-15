<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\SecurePaymentConfirmation;

use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\SecurePaymentConfirmation\SpcPaymentClientDataCollector;
use Webauthn\SecurePaymentConfirmation\SpcPaymentInput;
use Webauthn\Tests\SpcCeremonyFixture;
use Webauthn\Tests\SpcRegistrationFixture;

/**
 * @internal
 */
final class SpcPaymentClientDataCollectorTest extends TestCase
{
    #[Test]
    #[DataProvider('iconVariants')]
    public function appliesIssuedIconPolicy(bool $required, array $signedIcon, bool $valid): void
    {
        $instrument = [
            'displayName' => 'Card',
            'icon' => SpcCeremonyFixture::ICON,
            'iconMustBeShown' => $required,
        ];
        if (! $valid) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
            $this->expectExceptionMessage('The SPC ');
        }
        $this->verify(
            [
                'instrument' => $instrument,
            ],
            [
                'instrument' => [
                    'displayName' => 'Card',
                ] + $signedIcon,
            ]
        );
        static::assertTrue($valid);
    }

    public static function iconVariants(): iterable
    {
        foreach ([true, false] as $required) {
            $policy = $required ? 'required' : 'optional';
            $icon = [
                'icon' => SpcCeremonyFixture::ICON,
            ];
            yield $policy . ', omitted echo' => [$required, $icon, true];
            yield $policy . ', matches echo' => [$required, $icon + [
                'iconMustBeShown' => $required,
            ], true];
            yield $policy . ', mismatched echo' => [$required, $icon + [
                'iconMustBeShown' => ! $required,
            ], false];
            yield $policy . ', null echo' => [$required, $icon + [
                'iconMustBeShown' => null,
            ], false];
            yield $policy . ', integer echo' => [$required, $icon + [
                'iconMustBeShown' => 1,
            ], false];
            yield $policy . ', failed load' => [$required, [
                'icon' => '',
            ], ! $required];
            yield $policy . ', missing icon' => [$required, [], false];
            yield $policy . ', substituted icon' => [$required, [
                'icon' => 'https://other.example.test/icon',
            ], false];
        }
    }

    #[Test]
    #[DataProvider('logoVariants')]
    public function matchesOrderedLogoPrefixes(?array $indexes, bool $valid): void
    {
        $logos = [
            [
                'url' => 'https://images.example.test/1.png',
                'label' => 'One',
            ],
            [
                'url' => SpcCeremonyFixture::ICON,
                'label' => 'Two',
            ],
            [
                'url' => 'https://images.example.test/3.png',
                'label' => 'Three',
            ],
        ];
        $signed = $indexes === null ? [] : [
            'paymentEntitiesLogos' => array_map(
                static fn (int $index): array => $index >= 0 ? $logos[$index] : array_replace($logos[-$index - 1], [
                    'url' => '',
                ]),
                $indexes
            ),
        ];
        if (! $valid) {
            $this->expectException(AuthenticatorResponseVerificationException::class);
            $this->expectExceptionMessage('The SPC payment logos do not match.');
        }
        $this->verify([
            'paymentEntitiesLogos' => $logos,
        ], $signed);
        static::assertTrue($valid);
    }

    public static function logoVariants(): iterable
    {
        yield 'omitted' => [null, true];
        yield 'empty' => [[], true];
        yield 'shortest prefix' => [[0], true];
        yield 'partial prefix' => [[0, 1], true];
        yield 'full prefix' => [[0, 1, 2], true];
        yield 'expired logo retains label' => [[0, -2, 2], true];
        yield 'missing first' => [[1, 2], false];
        yield 'missing middle' => [[0, 2], false];
        yield 'missing middle with failed final image' => [[0, -3], false];
        yield 'reordered' => [[1, 0, 2], false];
        yield 'unexpected duplicate' => [[0, 0], false];
        yield 'extra' => [[0, 1, 2, 2], false];
    }

    #[Test]
    #[DataProvider('differentTerms')]
    public function rejectsEachMismatchingSignedField(array $issued, array $signed): void
    {
        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->verify($issued, $signed);
    }

    public static function differentTerms(): iterable
    {
        yield 'RP ID' => [[], [
            'rpId' => 'other.example.test',
        ]];
        yield 'top origin' => [[], [
            'topOrigin' => 'https://other.example.test',
        ]];
        yield 'unexpected payee origin' => [[], [
            'payeeOrigin' => SpcCeremonyFixture::MERCHANT,
        ]];
        yield 'explicit null payee origin' => [[], [
            'payeeOrigin' => null,
        ]];
        yield 'missing payee origin' => [[
            'payeeOrigin' => SpcCeremonyFixture::MERCHANT,
        ], []];
        yield 'changed payee origin' => [[
            'payeeOrigin' => SpcCeremonyFixture::MERCHANT,
        ], [
            'payeeOrigin' => SpcCeremonyFixture::ORIGIN,
        ]];
        yield 'changed payee name' => [[], [
            'payeeName' => 'Another name',
        ]];
        yield 'empty payee name' => [[], [
            'payeeName' => '',
        ]];
        yield 'null payee name' => [[], [
            'payeeName' => null,
        ]];
        yield 'missing currency' => [[], [
            'total' => [
                'value' => '12.30',
            ],
        ]];
        yield 'null currency' => [[], [
            'total' => [
                'currency' => null,
                'value' => '12.30',
            ],
        ]];
        yield 'wrong currency' => [[], [
            'total' => [
                'currency' => 'EUR',
                'value' => '12.30',
            ],
        ]];
        yield 'lowercase signed currency' => [[], [
            'total' => [
                'currency' => 'usd',
                'value' => '12.30',
            ],
        ]];
        yield 'different scale' => [[], [
            'total' => [
                'currency' => 'USD',
                'value' => '12.3',
            ],
        ]];
        yield 'numeric value' => [[], [
            'total' => [
                'currency' => 'USD',
                'value' => 12.30,
            ],
        ]];
        yield 'empty total value' => [[], [
            'total' => [
                'currency' => 'USD',
                'value' => '',
            ],
        ]];
        yield 'null total value' => [[], [
            'total' => [
                'currency' => 'USD',
                'value' => null,
            ],
        ]];
        yield 'unexpected amount wrapper' => [[], [
            'total' => [
                'amount' => [
                    'currency' => 'USD',
                    'value' => '12.30',
                ],
            ],
        ]];
        yield 'display name' => [[], [
            'instrument' => [
                'displayName' => 'Changed',
                'icon' => SpcCeremonyFixture::ICON,
            ],
        ]];
        yield 'missing display name' => [[], [
            'instrument' => [
                'icon' => SpcCeremonyFixture::ICON,
            ],
        ]];
        yield 'non-string display name' => [[], [
            'instrument' => [
                'displayName' => 1,
                'icon' => SpcCeremonyFixture::ICON,
            ],
        ]];
        yield 'unexpected details' => [[], [
            'instrument' => [
                'displayName' => 'Example card',
                'icon' => SpcCeremonyFixture::ICON,
                'details' => 'Changed',
            ],
        ]];
        yield 'explicit null details' => [[], [
            'instrument' => [
                'displayName' => 'Example card',
                'icon' => SpcCeremonyFixture::ICON,
                'details' => null,
            ],
        ]];
        yield 'missing issued details' => [
            [
                'instrument' => [
                    'displayName' => 'Example card',
                    'icon' => SpcCeremonyFixture::ICON,
                    'details' => 'Issued',
                ],
            ],
            [],
        ];
        yield 'issued details replaced by empty text' => [
            [
                'instrument' => [
                    'displayName' => 'Example card',
                    'icon' => SpcCeremonyFixture::ICON,
                    'details' => 'Issued',
                ],
            ],
            [
                'instrument' => [
                    'displayName' => 'Example card',
                    'icon' => SpcCeremonyFixture::ICON,
                    'details' => '',
                ],
            ],
        ];
        yield 'failed logo with wrong label' => [
            [
                'paymentEntitiesLogos' => [[
                    'url' => SpcCeremonyFixture::ICON,
                    'label' => 'Issued',
                ]],
            ],
            [
                'paymentEntitiesLogos' => [[
                    'url' => '',
                    'label' => 'Changed',
                ]],
            ],
        ];
        yield 'null logo URL' => [
            [
                'paymentEntitiesLogos' => [[
                    'url' => SpcCeremonyFixture::ICON,
                    'label' => 'Issued',
                ]],
            ],
            [
                'paymentEntitiesLogos' => [[
                    'url' => null,
                    'label' => 'Issued',
                ]],
            ],
        ];
    }

    private function verify(array $issued, array $signed): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        $baseTerms = SpcCeremonyFixture::terms($context);
        $expected = SpcPaymentInput::fromArray(array_replace($baseTerms, $issued));
        $response = SpcCredential::fromJson(
            json_encode($fixture->payment($context, array_replace($baseTerms, $signed)), JSON_THROW_ON_ERROR),
            SpcRegistrationFixture::serializer(),
        )->credential->response;

        (new SpcPaymentClientDataCollector($expected))->verifyCollectedClientData(
            $response->clientDataJSON,
            $fixture->paymentOptions($context),
            $response,
            SpcCeremonyFixture::RP_ID,
        );
    }
}
