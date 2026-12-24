<?php

declare(strict_types=1);

namespace Webauthn\Tests;

use ParagonIE\ConstantTime\Base64UrlSafe;
use Webauthn\PublicKeyCredentialDescriptor;

final class CredentialListFixture
{
    /**
     * @return iterable<string, array{array<array-key, PublicKeyCredentialDescriptor>}>
     */
    public static function lists(): iterable
    {
        $first = PublicKeyCredentialDescriptor::create('public-key', 'cred-a', ['internal']);
        $second = PublicKeyCredentialDescriptor::create('public-key', 'cred-b', ['usb', 'nfc']);
        $other = PublicKeyCredentialDescriptor::create('public-key', 'other');
        $validUtf8 = PublicKeyCredentialDescriptor::create('public-key', "\x01\x00", ['hybrid']);
        $invalidUtf8 = PublicKeyCredentialDescriptor::create('public-key', "\x00\xFF", ['internal']);

        yield 'array_filter removes middle record' => [array_filter(
            [$first, $other, $second],
            static fn (PublicKeyCredentialDescriptor $credential): bool => $credential !== $other,
        )];
        yield 'array_filter removes last record' => [array_filter(
            [$first, $second, $other],
            static fn (PublicKeyCredentialDescriptor $credential): bool => $credential !== $other,
        )];
        yield 'indexed by textual credential ID' => [self::indexById($first, $second)];
        yield 'indexed by binary credential ID with valid UTF-8' => [self::indexById($validUtf8, $first)];
        yield 'indexed by binary credential ID with invalid UTF-8' => [self::indexById($invalidUtf8, $first)];
        yield 'reversed numeric keys' => [[
            1 => $first,
            0 => $second,
        ]];
        yield 'empty' => [[]];
        yield 'single' => [[$first]];
        yield 'sequential' => [[$first, $second]];
        yield 'duplicate descriptors' => [[$first, $first, $second]];
    }

    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     * @return list<array{type: string, id: string, transports: array<string>}>
     */
    public static function serializedDescriptors(array $credentials): array
    {
        $expected = [];
        foreach ($credentials as $credential) {
            $expected[] = [
                'type' => 'public-key',
                'id' => Base64UrlSafe::encodeUnpadded($credential->id),
                'transports' => $credential->transports,
            ];
        }

        return $expected;
    }

    /**
     * @return array<array-key, PublicKeyCredentialDescriptor>
     */
    private static function indexById(PublicKeyCredentialDescriptor ...$credentials): array
    {
        $indexed = [];
        foreach ($credentials as $credential) {
            $indexed[$credential->id] = $credential;
        }

        return $indexed;
    }
}
