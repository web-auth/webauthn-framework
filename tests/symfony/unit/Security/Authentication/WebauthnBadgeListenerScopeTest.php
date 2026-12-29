<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Authentication;

use LogicException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\User\InMemoryUserProvider;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Authentication\WebauthnBadge;
use Webauthn\Bundle\Security\Authentication\WebauthnBadgeListener;
use Webauthn\Bundle\Security\Authentication\WebauthnPassport;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\Bundle\Functional\Assertion\SecurityKey;

/**
 * A badge that names a scope only redeems the options stored under this scope, as the verification helpers do. The
 * options of the "lax" scope do not require the user verification, and the assertions are signed without it.
 *
 * @internal
 */
final class WebauthnBadgeListenerScopeTest extends TestCase
{
    private const CHALLENGE = 'a challenge of thirty-two bytes!';

    #[Test]
    public function aBadgeWithAScopeRefusesTheOptionsOfAnotherScope(): void
    {
        $securityKey = new SecurityKey('localhost');
        $badge = $this->createBadge($securityKey, 'login');

        try {
            $this->createListener($securityKey, 'lax')
                ->checkPassport($this->createEvent($badge));
            static::fail('The options of another scope should have been refused.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('The options were not issued by this endpoint.', $exception->getMessage());
            static::assertNotNull($exception->publicKeyCredentialOptions);
        }

        static::assertFalse($badge->isResolved());
    }

    /**
     * A badge without scope and options without scope keep the behavior of the earlier versions.
     */
    #[Test]
    #[TestWith(['login', 'login'])]
    #[TestWith(['login', null])]
    #[TestWith([null, 'lax'])]
    #[TestWith([null, null])]
    public function theOtherOptionsAreRedeemed(?string $badgeScope, ?string $optionsScope): void
    {
        $securityKey = new SecurityKey('localhost');
        $badge = $this->createBadge($securityKey, $badgeScope);

        $this->createListener($securityKey, $optionsScope)
            ->checkPassport($this->createEvent($badge));

        static::assertTrue($badge->isResolved());
        static::assertSame('admin', $badge->getUser()->getUserIdentifier());
    }

    #[Test]
    public function anEmptyScopeIsRefused(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The scope must not be empty.');

        $this->createBadge(new SecurityKey('localhost'), '');
    }

    private function createBadge(SecurityKey $securityKey, ?string $scope): WebauthnBadge
    {
        $assertion = $securityKey->getAssertion(
            Base64UrlSafe::encodeUnpadded(self::CHALLENGE),
            'https://localhost',
            false
        );

        return new WebauthnBadge('localhost', $assertion, null, null, false, $scope);
    }

    private function createEvent(WebauthnBadge $badge): CheckPassportEvent
    {
        return new CheckPassportEvent(static::createStub(AuthenticatorInterface::class), new WebauthnPassport($badge));
    }

    private function createListener(SecurityKey $securityKey, ?string $scope): WebauthnBadgeListener
    {
        $userEntity = PublicKeyCredentialUserEntity::create('admin', 'foo', 'Admin');
        $options = PublicKeyCredentialRequestOptions::create(
            self::CHALLENGE,
            'localhost',
            [],
            PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        );
        $storage = static::createStub(OptionsStorage::class);
        $storage->method('get')
            ->willReturn(Item::create($options, $userEntity)->withScope($scope));
        $userEntities = static::createStub(PublicKeyCredentialUserEntityRepositoryInterface::class);
        $userEntities->method('findOneByUserHandle')
            ->willReturn($userEntity);
        $credentials = static::createStub(CredentialRecordRepositoryInterface::class);
        $credentials->method('findOneByCredentialId')
            ->willReturn($securityKey->credentialRecordFor('foo'));
        $factory = new CeremonyStepManagerFactory();

        return new WebauthnBadgeListener(
            $storage,
            (new WebauthnSerializerFactory(AttestationStatementSupportManager::create()))->create(),
            $userEntities,
            $credentials,
            AuthenticatorAssertionResponseValidator::create($factory->requestCeremony()),
            AuthenticatorAttestationResponseValidator::create($factory->creationCeremony()),
            new InMemoryUserProvider([
                'admin' => [
                    'password' => null,
                ],
            ]),
        );
    }
}
