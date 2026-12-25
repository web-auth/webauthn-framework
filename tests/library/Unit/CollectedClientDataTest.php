<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit;

use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\CollectedClientData;
use Webauthn\Denormalizer\CollectedClientDataDenormalizer;
use Webauthn\Exception\InvalidDataException;

/**
 * @internal
 */
final class CollectedClientDataTest extends TestCase
{
    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function tokenBindingDictionaries(): iterable
    {
        yield 'status "supported"' => [[
            'status' => 'supported',
        ]];
        yield 'status "not-supported"' => [[
            'status' => 'not-supported',
        ]];
        yield 'status "present" with the Token Binding ID' => [[
            'status' => 'present',
            'id' => Base64UrlSafe::encodeUnpadded('id'),
        ]];
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function tokenBindingsThatAreNotObjects(): iterable
    {
        yield 'string' => ['supported'];
        yield 'number' => [1];
        yield 'boolean' => [true];
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function tokenBindingsWithoutAKnownStatus(): iterable
    {
        yield 'missing status' => [[
            'id' => Base64UrlSafe::encodeUnpadded('id'),
        ]];
        yield 'unknown status' => [[
            'status' => 'unknown',
        ]];
        yield 'status that is not a string' => [[
            'status' => true,
        ]];
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function presentTokenBindingsWithoutTheirId(): iterable
    {
        yield 'missing id' => [[
            'status' => 'present',
        ]];
        yield 'empty id' => [[
            'status' => 'present',
            'id' => '',
        ]];
        yield 'id that is not a string' => [[
            'status' => 'present',
            'id' => 1,
        ]];
    }

    #[Test]
    public function collectedClientDataCanBeCreatedAndValuesAccessed(): void
    {
        // Given
        $collectedClientData = CollectedClientData::create(
            'raw_data',
            [
                'type' => 'type',
                'origin' => 'origin',
                'crossOrigin' => true,
                'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
                'extensions' => 'extensions',
                'tokenBinding' => [
                    'status' => 'present',
                    'id' => Base64UrlSafe::encodeUnpadded('id'),
                ],
            ]
        );

        // When
        $allKeys = $collectedClientData->all();

        // Then
        static::assertSame('raw_data', $collectedClientData->rawData);
        static::assertSame('origin', $collectedClientData->origin);
        static::assertTrue($collectedClientData->crossOrigin);
        static::assertSame('challenge', $collectedClientData->challenge);
        static::assertSame('type', $collectedClientData->type);
        static::assertSame(['type', 'origin', 'crossOrigin', 'challenge', 'extensions', 'tokenBinding'], $allKeys);
        static::assertTrue($collectedClientData->has('extensions'));
        static::assertSame('extensions', $collectedClientData->get('extensions'));
    }

    #[Test]
    public function clientDataWithoutTokenBindingIsAccepted(): void
    {
        $collectedClientData = CollectedClientData::create('raw_data', [
            'type' => 'type',
            'origin' => 'origin',
            'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
        ]);

        static::assertFalse($collectedClientData->has('tokenBinding'));
    }

    #[Test]
    #[DataProvider('invalidSpcClientDataContext')]
    public function refusesParsedSpcDataWithDifferentBytesOrInvalidFields(mixed $parsed): void
    {
        $raw = json_encode([
            'type' => 'webauthn.create',
            'origin' => 'https://payment.example.test',
            'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
        ], JSON_THROW_ON_ERROR);

        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('SPC client data bytes do not match.');
        (new CollectedClientDataDenormalizer())->denormalize($raw, CollectedClientData::class, 'json', [
            CollectedClientDataDenormalizer::SPC_CLIENT_DATA => $parsed,
        ]);
    }

    public static function invalidSpcClientDataContext(): iterable
    {
        $fields = [
            'type' => 'webauthn.create',
            'origin' => 'https://payment.example.test',
            'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
        ];
        $raw = json_encode($fields, JSON_THROW_ON_ERROR);

        yield 'non-array context' => [$raw];
        yield 'same parsed fields with different original bytes' => [["\n" . $raw, $fields]];
        yield 'matching bytes with missing fields' => [[$raw]];
        yield 'matching bytes with non-array fields' => [[$raw, (object) $fields]];
    }

    #[Test]
    public function aNullTokenBindingIsHandledAsAMissingOne(): void
    {
        $collectedClientData = CollectedClientData::create('raw_data', self::clientDataWithTokenBinding(null));

        static::assertNull($collectedClientData->get('tokenBinding'));
    }

    /**
     * The tokenBinding member is [RESERVED] since Webauthn Level 3, which still defines the TokenBinding dictionary it
     * holds (section 5.8.1). A client that sends the member sends that dictionary.
     *
     * @param array<string, string> $tokenBinding
     */
    #[Test]
    #[DataProvider('tokenBindingDictionaries')]
    public function aTokenBindingDictionaryIsAccepted(array $tokenBinding): void
    {
        $collectedClientData = CollectedClientData::create(
            'raw_data',
            self::clientDataWithTokenBinding($tokenBinding)
        );

        static::assertSame($tokenBinding, $collectedClientData->get('tokenBinding'));
    }

    /**
     * F-15 of the FIDO Conformance Tools, in Server-ServerAuthenticatorAttestationResponse-Resp-2 and
     * Server-ServerAuthenticatorAssertionResponse-Resp-2.
     */
    #[Test]
    #[DataProvider('tokenBindingsThatAreNotObjects')]
    public function aTokenBindingThatIsNotAnObjectIsRejected(mixed $tokenBinding): void
    {
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('Invalid parameter "tokenBinding". Shall be an object.');

        CollectedClientData::create('raw_data', self::clientDataWithTokenBinding($tokenBinding));
    }

    /**
     * F-16 and F-17 of the FIDO Conformance Tools, in Server-ServerAuthenticatorAttestationResponse-Resp-2 and
     * Server-ServerAuthenticatorAssertionResponse-Resp-2.
     *
     * @param array<string, mixed> $tokenBinding
     */
    #[Test]
    #[DataProvider('tokenBindingsWithoutAKnownStatus')]
    public function aTokenBindingWithoutAKnownStatusIsRejected(array $tokenBinding): void
    {
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage(
            'Invalid parameter "tokenBinding.status". Shall be "present", "supported" or "not-supported".'
        );

        CollectedClientData::create('raw_data', self::clientDataWithTokenBinding($tokenBinding));
    }

    /**
     * @param array<string, mixed> $tokenBinding
     */
    #[Test]
    #[DataProvider('presentTokenBindingsWithoutTheirId')]
    public function aPresentTokenBindingWithoutItsIdIsRejected(array $tokenBinding): void
    {
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage(
            'Invalid parameter "tokenBinding.id". Shall be a non-empty string when the status is "present".'
        );

        CollectedClientData::create('raw_data', self::clientDataWithTokenBinding($tokenBinding));
    }

    /**
     * @return iterable<string, array{string, mixed, string}>
     */
    public static function mistypedMembers(): iterable
    {
        yield 'crossOrigin as a string' => ['crossOrigin', 'true', 'Invalid parameter "crossOrigin". Shall be a boolean.'];
        yield 'crossOrigin as a number' => ['crossOrigin', 1, 'Invalid parameter "crossOrigin". Shall be a boolean.'];
        yield 'topOrigin as a number' => ['topOrigin', 1, 'Invalid parameter "topOrigin". Shall be a string.'];
        yield 'topOrigin as an array' => ['topOrigin', [], 'Invalid parameter "topOrigin". Shall be a string.'];
    }

    #[Test]
    #[DataProvider('mistypedMembers')]
    public function aMistypedMemberIsRejected(string $member, mixed $value, string $message): void
    {
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage($message);

        CollectedClientData::create('raw_data', [
            'type' => 'type',
            'origin' => 'origin',
            'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
            $member => $value,
        ]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function challengesThatAreNotBase64UrlWithoutPadding(): iterable
    {
        yield 'padded' => ['AAA='];
        yield 'character outside the alphabet' => ['A$$$'];
        yield 'last character that completes no byte' => ['A'];
    }

    #[Test]
    #[DataProvider('challengesThatAreNotBase64UrlWithoutPadding')]
    public function aChallengeThatIsNotBase64UrlWithoutPaddingIsRejected(string $challenge): void
    {
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage('Invalid parameter "challenge". Shall be base64url encoded without padding.');

        CollectedClientData::create('raw_data', [
            'type' => 'type',
            'origin' => 'origin',
            'challenge' => $challenge,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private static function clientDataWithTokenBinding(mixed $tokenBinding): array
    {
        return [
            'type' => 'type',
            'origin' => 'origin',
            'challenge' => Base64UrlSafe::encodeUnpadded('challenge'),
            'tokenBinding' => $tokenBinding,
        ];
    }
}
