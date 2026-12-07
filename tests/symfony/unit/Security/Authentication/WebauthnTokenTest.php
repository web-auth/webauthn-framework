<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Authentication;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\Bundle\Security\Authentication\Token\WebauthnToken;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * @internal
 */
final class WebauthnTokenTest extends TestCase
{
    #[Test]
    public function theTokenKeepsItsValuesThroughSerialization(): void
    {
        // Given
        $userEntity = PublicKeyCredentialUserEntity::create('admin', 'foo', 'Foo BAR (-_-)');
        $token = new WebauthnToken(
            $userEntity,
            PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create('', 'localhost'),
                $userEntity,
                'challenge'
            ),
            PublicKeyCredentialDescriptor::create(
                PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                '0123456789'
            ),
            true,
            false,
            100,
            AuthenticationExtensions::create(),
            'main',
            ['ROLE_USER'],
            true,
            false,
        );

        // When
        $restored = unserialize(serialize($token));

        // Then
        static::assertInstanceOf(WebauthnToken::class, $restored);
        static::assertSame('admin', $restored->getPublicKeyCredentialUserEntity()->name);
        static::assertSame('0123456789', $restored->getPublicKeyCredentialDescriptor()->id);
        static::assertSame('challenge', $restored->getPublicKeyCredentialOptions()->challenge);
        static::assertTrue($restored->isUserPresent());
        static::assertFalse($restored->isUserVerified());
        static::assertSame(100, $restored->getSignCount());
        static::assertInstanceOf(AuthenticationExtensions::class, $restored->getExtensions());
        static::assertSame('main', $restored->getFirewallName());
        static::assertSame(['ROLE_USER'], $restored->getRoleNames());
        static::assertTrue($restored->isBackupEligible());
        static::assertFalse($restored->isBackedUp());
    }

    #[Test]
    public function theSerializedPayloadNoLongerCarriesTheReservedBits(): void
    {
        // Given
        $userEntity = PublicKeyCredentialUserEntity::create('admin', 'foo', 'Foo BAR (-_-)');
        $token = new WebauthnToken(
            $userEntity,
            PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create('', 'localhost'),
                $userEntity,
                'challenge'
            ),
            PublicKeyCredentialDescriptor::create(
                PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                '0123456789'
            ),
            true,
            true,
            42,
            null,
            'main',
        );

        // When
        $payload = $token->__serialize();

        // Then
        static::assertCount(11, $payload);
        static::assertSame(42, $payload[7]);
        static::assertNull($payload[8]);
        static::assertSame('main', $payload[9]);
        static::assertFalse(method_exists($token, 'getReservedForFutureUse1'));
        static::assertFalse(method_exists($token, 'getReservedForFutureUse2'));
    }
}
