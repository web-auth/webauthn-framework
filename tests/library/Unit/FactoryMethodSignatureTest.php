<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use Symfony\Component\Uid\Uuid;
use TypeError;
use Webauthn\AttestationStatement\AttestationObject;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorData;
use Webauthn\CollectedClientData;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * The static factories of classes that applications extend keep the signature they had in 5.3: a class overriding
 * create() with that signature must still load. The arguments added in 5.4 are read with func_get_arg() until 6.0.
 *
 * @internal
 */
final class FactoryMethodSignatureTest extends TestCase
{
    /**
     * @return iterable<string, array{class-string, int}>
     */
    public static function factories(): iterable
    {
        yield 'AuthenticatorAssertionResponse' => [AuthenticatorAssertionResponse::class, 5];
        yield 'AuthenticatorAttestationResponse' => [AuthenticatorAttestationResponse::class, 3];
        yield 'CredentialRecord' => [CredentialRecord::class, 13];
    }

    #[Test]
    #[DataProvider('factories')]
    public function theFactoryDeclaresTheParametersOfVersion53(string $class, int $parameters): void
    {
        static::assertSame($parameters, (new ReflectionMethod($class, 'create'))->getNumberOfParameters());
    }

    #[Test]
    public function theAssertionResponseStillReceivesItsClientExtensionResults(): void
    {
        $extensions = self::extensions();

        $response = AuthenticatorAssertionResponse::create(
            self::clientData(),
            self::authenticatorData(),
            'signature',
            'user-handle',
            null,
            $extensions
        );

        static::assertSame($extensions, $response->clientExtensionResults);
        static::assertNull(
            AuthenticatorAssertionResponse::create(self::clientData(), self::authenticatorData(), 'signature')
                ->clientExtensionResults
        );
    }

    #[Test]
    public function theAttestationResponseStillReceivesItsClientExtensionResults(): void
    {
        $extensions = self::extensions();

        $response = AuthenticatorAttestationResponse::create(
            self::clientData(),
            self::attestationObject(),
            ['usb'],
            $extensions
        );

        static::assertSame($extensions, $response->clientExtensionResults);
        static::assertNull(
            AuthenticatorAttestationResponse::create(self::clientData(), self::attestationObject())
                ->clientExtensionResults
        );
    }

    #[Test]
    public function theCredentialRecordStillReceivesItsRelyingPartyIdentifier(): void
    {
        static::assertSame('example.com', self::credentialRecord('example.com')->rpId);
        static::assertNull(self::credentialRecord()->rpId);
    }

    #[Test]
    public function anAssertionResponseRefusesClientExtensionResultsOfAnotherType(): void
    {
        $this->expectException(TypeError::class);
        $this->expectExceptionMessage(
            'Webauthn\AuthenticatorAssertionResponse::create(): Argument #6 ($clientExtensionResults) must be of type ?Webauthn\AuthenticationExtensions\AuthenticationExtensions, array given'
        );

        AuthenticatorAssertionResponse::create(
            self::clientData(),
            self::authenticatorData(),
            'signature',
            null,
            null,
            []
        );
    }

    #[Test]
    public function anAttestationResponseRefusesClientExtensionResultsOfAnotherType(): void
    {
        $this->expectException(TypeError::class);
        $this->expectExceptionMessage(
            'Webauthn\AuthenticatorAttestationResponse::create(): Argument #4 ($clientExtensionResults) must be of type ?Webauthn\AuthenticationExtensions\AuthenticationExtensions, string given'
        );

        AuthenticatorAttestationResponse::create(self::clientData(), self::attestationObject(), [], 'extensions');
    }

    #[Test]
    public function aCredentialRecordRefusesARelyingPartyIdentifierOfAnotherType(): void
    {
        $this->expectException(TypeError::class);
        $this->expectExceptionMessage(
            'Webauthn\CredentialRecord::create(): Argument #14 ($rpId) must be of type ?string, int given'
        );

        self::credentialRecord(42);
    }

    private static function credentialRecord(mixed ...$rpId): CredentialRecord
    {
        return CredentialRecord::create(
            'credential-id',
            'public-key',
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::v4(),
            'public-key-data',
            'user-handle',
            0,
            null,
            null,
            null,
            null,
            ...$rpId
        );
    }

    private static function extensions(): AuthenticationExtensions
    {
        return AuthenticationExtensions::create([AuthenticationExtension::create('credProps', [
            'rk' => true,
        ])]);
    }

    private static function clientData(): CollectedClientData
    {
        return CollectedClientData::create('{}', [
            'type' => 'webauthn.get',
            'challenge' => 'Y2hhbGxlbmdl',
            'origin' => 'https://example.com',
        ]);
    }

    private static function authenticatorData(): AuthenticatorData
    {
        return AuthenticatorData::create('', hash('sha256', 'example.com', true), "\x01", 0);
    }

    private static function attestationObject(): AttestationObject
    {
        return AttestationObject::create(
            '',
            AttestationStatement::createNone('none', [], EmptyTrustPath::create()),
            self::authenticatorData()
        );
    }
}
