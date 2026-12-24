<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Authentication;

use ArrayObject;
use Closure;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\InMemoryUserProvider;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Uid\Uuid;
use Webauthn\AttestationStatement\AttestationObject;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AttestedCredentialData;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorData;
use Webauthn\Bundle\Repository\CanRegisterUserEntity;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Authentication\WebauthnBadge;
use Webauthn\Bundle\Security\Authentication\WebauthnBadgeListener;
use Webauthn\Bundle\Security\Authentication\WebauthnPassport;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CollectedClientData;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\Tests\SpcCeremonyFixture;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * A badge that allows registration and brings its own user loader. The user entity repository reports the username
 * "operator" free. The listener must also ask the user loader, the way the badge calls it, before it registers
 * anything: the user of the passport is the one this loader returns for the username. The ceremony itself has no step
 * here, so that any attestation response is accepted.
 *
 * @internal
 */
final class WebauthnBadgeListenerRegistrationTest extends TestCase
{
    private const USERNAME = 'operator';

    private const ATTRIBUTES = [
        'tenant' => 'acme',
    ];

    #[Test]
    public function aUsernameTheUserLoaderAlreadyKnowsIsNotRegistered(): void
    {
        $saved = new ArrayObject();
        $calls = new ArrayObject();
        $staff = new InMemoryUser(self::USERNAME, null, ['ROLE_ADMIN']);
        $badge = $this->createBadge(static function (string $identifier, array $attributes) use (
            $calls,
            $staff
        ): UserInterface {
            $calls->append([$identifier, $attributes]);

            return $staff;
        });

        try {
            $this->createListener($saved)
                ->checkPassport($this->createEvent($badge));
            static::fail('The registration should have been refused.');
        } catch (WebauthnAuthenticationFailureException $exception) {
            static::assertSame('The username already exists', $exception->getMessage());
        }

        static::assertSame([[self::USERNAME, self::ATTRIBUTES]], $calls->getArrayCopy());
        static::assertFalse($badge->isResolved());
        static::assertSame([], $saved->getArrayCopy());
    }

    /**
     * The user loader does not know the username until the user entity is saved: it either returns null or throws.
     */
    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function aUsernameTheUserLoaderDoesNotKnowIsRegistered(bool $throws): void
    {
        $saved = new ArrayObject();
        $newUser = new InMemoryUser(self::USERNAME, null);
        $badge = $this->createBadge(static function (string $identifier) use ($saved, $newUser, $throws): ?UserInterface {
            if ($saved->offsetExists('user-entity')) {
                return $newUser;
            }

            return $throws ? throw new UserNotFoundException() : null;
        });

        $this->createListener($saved)
            ->checkPassport($this->createEvent($badge));

        static::assertTrue($badge->isResolved());
        static::assertSame($newUser, $badge->getUser());
        static::assertSame(['user-entity', 'credential-record'], array_keys($saved->getArrayCopy()));
    }

    #[Test]
    public function markedOptionsCannotRegisterAnAccountThroughAnOrdinaryBadge(): void
    {
        $saved = new ArrayObject();
        $badge = $this->createBadge(static function (): never {
            static::fail('An SPC registration reached the ordinary user loader.');
        });
        $this->createListener($saved, SpcCeremonyFixture::context('https://localhost'))
            ->checkPassport($this->createEvent($badge));

        static::assertFalse($badge->isResolved());
        static::assertSame([], $saved->getArrayCopy());
    }

    private function createBadge(Closure $userLoader): WebauthnBadge
    {
        return new WebauthnBadge('localhost', '{}', $userLoader, self::ATTRIBUTES, true);
    }

    private function createEvent(WebauthnBadge $badge): CheckPassportEvent
    {
        return new CheckPassportEvent(static::createStub(AuthenticatorInterface::class), new WebauthnPassport($badge));
    }

    /**
     * @param ArrayObject<string, object> $saved What the repositories were asked to save, in order
     */
    private function createListener(ArrayObject $saved, ?SpcContext $spc = null): WebauthnBadgeListener
    {
        $userEntity = PublicKeyCredentialUserEntity::create(self::USERNAME, 'user-handle', 'Operator');
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('Relying Party', 'localhost'),
            $userEntity,
            'challenge'
        );
        $authenticatorData = AuthenticatorData::create(
            '',
            hash('sha256', 'localhost', true),
            "\x45",
            0,
            AttestedCredentialData::create(Uuid::fromString(
                '00000000-0000-0000-0000-000000000000'
            ), 'credential-id', 'credential-public-key')
        );
        $response = AuthenticatorAttestationResponse::create(
            CollectedClientData::create('{}', [
                'type' => 'webauthn.create',
                'challenge' => 'Y2hhbGxlbmdl',
                'origin' => 'https://localhost',
            ]),
            AttestationObject::create(
                '',
                AttestationStatement::createNone('none', [], EmptyTrustPath::create()),
                $authenticatorData
            )
        );

        $serializer = static::createStub(SerializerInterface::class);
        $serializer->method('deserialize')
            ->willReturn(PublicKeyCredential::create('public-key', 'credential-id', $response));
        $optionsStorage = static::createStub(OptionsStorage::class);
        $item = Item::create($options, $userEntity);
        $optionsStorage->method('get')
            ->willReturn($spc === null ? $item : $item->withSpc($spc));

        $userEntityRepository = static::createStubForIntersectionOfInterfaces([
            PublicKeyCredentialUserEntityRepositoryInterface::class,
            CanRegisterUserEntity::class,
        ]);
        $userEntityRepository->method('findOneByUsername')
            ->willReturn(null);
        $userEntityRepository->method('saveUserEntity')
            ->willReturnCallback(static function (PublicKeyCredentialUserEntity $userEntity) use ($saved): void {
                $saved['user-entity'] = $userEntity;
            });
        $credentialRecordRepository = static::createStubForIntersectionOfInterfaces([
            CredentialRecordRepositoryInterface::class,
            CanSaveCredentialRecord::class,
        ]);
        $credentialRecordRepository->method('findOneByCredentialId')
            ->willReturn(null);
        $credentialRecordRepository->method('saveCredentialRecord')
            ->willReturnCallback(static function (CredentialRecord $credentialRecord) use ($saved): void {
                $saved['credential-record'] = $credentialRecord;
            });

        return new WebauthnBadgeListener(
            $optionsStorage,
            $serializer,
            $userEntityRepository,
            $credentialRecordRepository,
            AuthenticatorAssertionResponseValidator::create(new CeremonyStepManager([])),
            AuthenticatorAttestationResponseValidator::create(new CeremonyStepManager([])),
            new InMemoryUserProvider()
        );
    }
}
