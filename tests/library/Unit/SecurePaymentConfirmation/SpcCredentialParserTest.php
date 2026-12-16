<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\SecurePaymentConfirmation;

use function chr;
use Closure;
use function is_string;
use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\Exception\InvalidDataException;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\Tests\SpcCeremonyFixture;
use Webauthn\Tests\SpcRegistrationFixture;

/**
 * @internal
 */
final class SpcCredentialParserTest extends TestCase
{
    #[Test]
    public function preservesOriginalBytesAndRegistrationPaymentPresence(): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        foreach ([null, true] as $withPayment) {
            $envelope = $fixture->registration($context, $withPayment, bom: true, clientChanges: [
                'other_keys_can_be_added_here' => 'test-only marker',
            ]);
            $clientData = self::parse($envelope)->credential->response->clientDataJSON;
            static::assertSame(Base64UrlSafe::decodeNoPadding($envelope['response']['clientDataJSON']), $clientData->rawData);
            static::assertSame($withPayment === true, $clientData->has('payment'));
            static::assertSame('test-only marker', $clientData->get('other_keys_can_be_added_here'));
        }
    }

    #[Test]
    public function acceptsBothRpSpellingsWhenTheyAgree(): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        $envelope = $fixture->payment($context, SpcCeremonyFixture::terms($context) + [
            'rp' => SpcCeremonyFixture::RP_ID,
        ]);
        $envelope['clientExtensionResults'] = [
            'payment' => (object) [],
        ];
        $credential = self::parse($envelope);
        static::assertInstanceOf(AuthenticatorAssertionResponse::class, $credential->credential->response);
        static::assertNull($credential->credential->response->attestationObject);
    }

    #[Test]
    #[DataProvider('assertionAttestationValues')]
    public function rejectsAttestationOnAnSpcAssertion(?string $attestationObject): void
    {
        $fixture = new SpcCeremonyFixture();
        $envelope = $fixture->payment(SpcCeremonyFixture::context());
        $envelope['response']['attestationObject'] = $attestationObject;

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC responses cannot contain both response.signature and response.attestationObject.');
        self::parse($envelope);
    }

    public static function assertionAttestationValues(): iterable
    {
        yield 'nonempty member' => ['AQ'];
        yield 'explicit null' => [null];
    }

    #[Test]
    public function rejectsASignatureOnAnSpcRegistration(): void
    {
        $fixture = new SpcCeremonyFixture();
        $envelope = $fixture->registration(SpcCeremonyFixture::context());
        $envelope['response']['signature'] = 'AQ';

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC responses cannot contain both response.signature and response.attestationObject.');
        self::parse($envelope);
    }

    #[Test]
    public function requiresDenormalizationSupport(): void
    {
        $fixture = new SpcCeremonyFixture();
        $json = json_encode($fixture->registration(SpcCeremonyFixture::context()), JSON_THROW_ON_ERROR);
        $serializer = $this->createMock(SerializerInterface::class);
        $serializer->expects(static::never())->method('deserialize');

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC requires the WebAuthn serializer with denormalization support.');
        SpcCredential::fromJson($json, $serializer);
    }

    #[Test]
    #[DataProvider('serializerFailures')]
    public function wrapsSerializerFailuresWithoutExposingInput(Throwable $failure): void
    {
        $fixture = new SpcCeremonyFixture();
        $json = json_encode($fixture->registration(SpcCeremonyFixture::context()), JSON_THROW_ON_ERROR);
        $serializer = $this->createMockForIntersectionOfInterfaces([SerializerInterface::class, DenormalizerInterface::class]);
        $serializer->expects(static::once())->method('denormalize')->willThrowException($failure);
        $serializer->expects(static::never())->method('deserialize');

        try {
            SpcCredential::fromJson($json, $serializer);
            static::fail('The serializer failed but the parser returned a credential.');
        } catch (InvalidDataException $exception) {
            static::assertSame('Invalid SPC credential.', $exception->getMessage());
            static::assertNull($exception->data);
            static::assertSame($failure, $exception->getPrevious());
        }
    }

    public static function serializerFailures(): iterable
    {
        yield 'validation exception carries input' => [InvalidDataException::create('fixture data', 'Invalid fixture data')];
        yield 'other serializer exception' => [new RuntimeException('Unexpected fixture data')];
    }

    #[Test]
    #[DataProvider('malformed')]
    public function rejectsInvalidShapesAndEncodings(Closure $change, bool $payment = false, bool $proof = false): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        $envelope = $payment ? $fixture->payment($context, withProof: $proof) : $fixture->registration($context, withProof: $proof);
        $this->expectException(InvalidDataException::class);

        self::parse($change($envelope));
    }

    public static function malformed(): iterable
    {
        foreach (['[]', 'null', '5', '"string"', '{', '"' . chr(0xFF) . '"'] as $json) {
            yield 'invalid envelope ' . bin2hex($json) => [
                static fn (array $unused): string => $json,
            ];
        }
        foreach ([[], null, false, 'x'] as $value) {
            foreach (['response', 'clientExtensionResults'] as $member) {
                yield $member . ' ' . json_encode($value) => [
                    static fn (array $data): array => array_replace($data, [
                        $member => $value,
                    ]),
                ];
            }
            yield 'payment shape ' . json_encode($value) => [
                static fn (array $data): array => self::editClient($data, 'payment', $value),
            ];
            yield 'output payment shape ' . json_encode($value) => [
                static fn (array $data): array => array_replace($data, [
                    'clientExtensionResults' => [
                        'payment' => $value,
                    ],
                ]),
            ];
        }
        yield 'missing clientExtensionResults' => [static function (array $data): array {
            unset($data['clientExtensionResults']);
            return $data;
        }];
        yield 'wrong credential type' => [
            static fn (array $data): array => array_replace($data, [
                'type' => 'other',
            ]),
        ];
        yield 'mismatched IDs' => [
            static fn (array $data): array => array_replace($data, [
                'rawId' => 'AA',
            ]),
        ];
        yield 'ID with nonzero pad bits' => [
            static fn (array $data): array => array_replace($data, [
                'id' => 'AB',
                'rawId' => 'AA',
            ]),
        ];
        yield 'empty ID' => [
            static fn (array $data): array => array_replace($data, [
                'id' => '',
            ]),
        ];
        yield 'empty challenge' => [
            static fn (array $data): array => self::editClient($data, 'challenge', ''),
        ];
        yield 'padded challenge' => [
            static fn (array $data): array => self::editClient($data, 'challenge', 'AA=='),
        ];
        yield 'non-string ceremony type' => [
            static fn (array $data): array => self::editClient($data, 'type', 1),
        ];
        yield 'empty origin' => [
            static fn (array $data): array => self::editClient($data, 'origin', ''),
        ];
        yield 'invalid crossOrigin' => [
            static fn (array $data): array => self::editClient($data, 'crossOrigin', 'false'),
        ];
        yield 'null topOrigin' => [
            static fn (array $data): array => self::editClient($data, 'topOrigin', null),
        ];
        yield 'empty topOrigin' => [
            static fn (array $data): array => self::editClient($data, 'topOrigin', ''),
        ];
        yield 'array tokenBinding' => [
            static fn (array $data): array => self::editClient($data, 'tokenBinding', []),
        ];
        yield 'empty assertion payment' => [
            static fn (array $data): array => self::editClient($data, 'payment', (object) []),
            true,
        ];
        yield 'missing assertion payment' => [static function (array $data): array {
            $raw = Base64UrlSafe::decodeNoPadding($data['response']['clientDataJSON']);
            $fields = json_decode($raw, false, flags: JSON_THROW_ON_ERROR);
            unset($fields->payment);
            $data['response']['clientDataJSON'] = Base64UrlSafe::encodeUnpadded(json_encode($fields, JSON_THROW_ON_ERROR));
            return $data;
        }, true];
        foreach ([
            'topOrigin' => null,
            'total' => [],
            'instrument' => null,
            'paymentEntitiesLogos' => (object) [],
        ] as $member => $invalid) {
            yield 'invalid payment ' . $member => [
                static fn (array $data): array => self::editClient(
                    $data,
                    'payment',
                    array_replace(SpcCeremonyFixture::terms(SpcCeremonyFixture::context()), [
                        $member => $invalid,
                    ]),
                ),
                true,
            ];
        }
        yield 'signed logos containing a list instead of a dictionary' => [
            static fn (array $data): array => self::editClient(
                $data,
                'payment',
                SpcCeremonyFixture::terms(SpcCeremonyFixture::context()) + [
                    'paymentEntitiesLogos' => [[]],
                ],
            ),
            true,
        ];
        foreach ([
            'attestationObject' => null,
            'authenticatorData' => 'AB',
            'publicKey' => 'AA==',
            'transports' => 'internal',
        ] as $member => $invalid) {
            yield 'invalid registration response ' . $member => [static function (array $data) use ($member, $invalid): array {
                $data['response'][$member] = $invalid;
                return $data;
            }];
        }
        yield 'invalid transport in list' => [static function (array $data): array {
            $data['response']['transports'] = [null];
            return $data;
        }];
        yield 'non-object top-level token binding' => [
            static fn (array $data): array => self::editClient($data, 'tokenBinding', ''),
        ];
        yield 'invalid extension name prevents serializer from preserving the dictionary' => [
            static fn (array $data): array => array_replace($data, [
                'clientExtensionResults' => (object) [
                    0 => true,
                ],
            ]),
        ];
        yield 'missing signature' => [static function (array $data): array {
            unset($data['response']['signature']);
            return $data;
        }, true];
        yield 'null proof' => [static function (array $data): array {
            $data['clientExtensionResults']['payment']['browserBoundSignature'] = null;
            return $data;
        }, false, true];
        yield 'proof list' => [static function (array $data): array {
            $data['clientExtensionResults']['payment']['browserBoundSignature'] = [];
            return $data;
        }, false, true];
        yield 'missing proof signature' => [static function (array $data): array {
            $data['clientExtensionResults']['payment']['browserBoundSignature'] = (object) [];
            return $data;
        }, false, true];
        yield 'orphaned key' => [
            static fn (array $data): array => array_replace($data, [
                'clientExtensionResults' => (object) [],
            ]),
            false,
            true,
        ];
        yield 'orphaned signature' => [
            static fn (array $data): array => self::editClient($data, 'payment', (object) []),
            false,
            true,
        ];
        yield 'null BBK' => [
            static fn (array $data): array => self::editClient($data, 'payment', [
                'browserBoundPublicKey' => null,
            ]),
        ];
        yield 'historical rp only' => [
            static fn (array $data): array => self::editClient($data, 'payment', [
                'rp' => SpcCeremonyFixture::RP_ID,
            ]),
            true,
        ];
        yield 'conflicting rp alias' => [
            static fn (array $data): array => self::editClient(
                $data,
                'payment',
                SpcCeremonyFixture::terms(SpcCeremonyFixture::context()) + [
                    'rp' => 'another.test',
                ]
            ),
            true,
        ];
    }

    #[Test]
    #[DataProvider('alternateProofEncodings')]
    public function refusesAlternateEncodingsOfTheSameProof(bool $standard): void
    {
        $fixture = json_decode(file_get_contents(SpcRegistrationFixture::PATH), true, flags: JSON_THROW_ON_ERROR);
        $credential = $fixture['credential'];
        $value = &$credential['clientExtensionResults']['payment']['browserBoundSignature']['signature'];
        $value = $standard ? strtr($value, '-_', '+/') : Base64UrlSafe::encode(Base64UrlSafe::decodeNoPadding($value));
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('Invalid SPC base64url for browserBoundSignature.signature');

        self::parse($credential);
    }

    public static function alternateProofEncodings(): iterable
    {
        yield 'standard alphabet' => [true];
        yield 'padding' => [false];
    }

    private static function editClient(array $envelope, string $key, mixed $value): array
    {
        $raw = Base64UrlSafe::decodeNoPadding($envelope['response']['clientDataJSON']);
        $fields = json_decode($raw, false, flags: JSON_THROW_ON_ERROR);
        $fields->{$key} = $value;
        $envelope['response']['clientDataJSON'] = Base64UrlSafe::encodeUnpadded(json_encode($fields, JSON_THROW_ON_ERROR));

        return $envelope;
    }

    private static function parse(array|string $envelope): SpcCredential
    {
        return SpcCredential::fromJson(
            is_string($envelope) ? $envelope : json_encode($envelope, JSON_THROW_ON_ERROR),
            SpcCeremonyFixture::serializer(),
        );
    }
}
