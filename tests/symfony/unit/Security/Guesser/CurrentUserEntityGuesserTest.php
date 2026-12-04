<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Guesser;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Bundle\SecurityBundle\Security\FirewallConfig;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\EquatableInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;
use Webauthn\Bundle\Exception\MissingUserEntityException;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\Bundle\Functional\MemberUser;
use Webauthn\Tests\Bundle\Functional\StaffUser;

/**
 * The user entity is found by the identifier of the signed-in user. It must only be returned to the account that the
 * user providers a credential signs in with load for the name of the entity, never to a namesake that another user
 * provider signed in. The user entity repository knows `admin`, whose user handle is `foo`, and finds it whatever the
 * case of the username.
 *
 * @internal
 */
final class CurrentUserEntityGuesserTest extends TestCase
{
    #[Test]
    public function theAccountOfTheFirewallUserProviderGetsItsUserEntity(): void
    {
        $guesser = $this->guesser(
            new StaffUser('admin', ['ROLE_USER', 'ROLE_ADMIN'], 'hash'),
            [
                'main' => self::userProvider([new StaffUser('admin', ['ROLE_ADMIN', 'ROLE_USER'], 'hash')]),
            ],
            []
        );

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    /**
     * @param list<UserInterface> $accounts the accounts of the user provider of the firewall
     */
    #[Test]
    #[DataProvider('provideNamesakes')]
    public function aNamesakeOfTheAccountOfTheFirewallUserProviderIsRefused(UserInterface $user, array $accounts): void
    {
        $guesser = $this->guesser($user, [
            'main' => self::userProvider($accounts),
        ], []);

        $this->expectException(MissingUserEntityException::class);
        $this->expectExceptionMessage('Unable to find the user entity');

        $guesser->findUserEntity(new Request());
    }

    /**
     * @return iterable<string, array{UserInterface, list<UserInterface>}>
     */
    public static function provideNamesakes(): iterable
    {
        $account = new StaffUser('admin', ['ROLE_ADMIN'], 'hash');

        yield 'another class' => [new MemberUser('admin', ['ROLE_ADMIN']), [$account]];
        yield 'a role the account does not have' => [
            new StaffUser('admin', ['ROLE_ADMIN', 'ROLE_ALLOWED_TO_SWITCH'], 'hash'),
            [$account],
        ];
        yield 'a role missing' => [
            new StaffUser('admin', ['ROLE_ADMIN'], 'hash'),
            [new StaffUser('admin', ['ROLE_ADMIN', 'ROLE_SUPER_ADMIN'], 'hash')],
        ];
        yield 'another identifier' => [new StaffUser('ADMIN', ['ROLE_ADMIN'], 'hash'), [$account]];
        yield 'another password' => [new StaffUser('admin', ['ROLE_ADMIN'], 'other hash'), [$account]];
        yield 'a user that says it is not the account' => [
            new InMemoryUser('admin', 'member password', ['ROLE_ADMIN']),
            [new InMemoryUser('admin', 'staff password', ['ROLE_ADMIN'])],
        ];
    }

    #[Test]
    public function theLoadedAccountItselfGetsItsUserEntityWithoutBeingCompared(): void
    {
        $account = static::createMock(UserInterface::class);
        $account->method('getUserIdentifier')
            ->willReturn('admin');
        $account->expects(static::never())
            ->method('getRoles');
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken($account, 'main', ['ROLE_ADMIN']));
        $guesser = new CurrentUserEntityGuesser($tokenStorage, self::repository(), null, null, [
            self::userProvider([$account]),
        ]);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    /**
     * @param list<UserInterface> $accounts the accounts of the user provider of the firewall
     */
    #[Test]
    #[DataProvider('provideAccountsOfARelatedClass')]
    public function anAccountOfARelatedClassGetsItsUserEntity(UserInterface $user, array $accounts): void
    {
        $guesser = $this->guesser($user, [
            'main' => self::userProvider($accounts),
        ], []);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    /**
     * @return iterable<string, array{UserInterface, list<UserInterface>}>
     */
    public static function provideAccountsOfARelatedClass(): iterable
    {
        $account = new StaffUser('admin', ['ROLE_ADMIN'], 'hash');
        $proxy = new class('admin', ['ROLE_ADMIN'], 'hash') extends StaffUser {
        };

        yield 'the signed-in user extends the class of the account' => [$proxy, [$account]];
        yield 'the account extends the class of the signed-in user' => [$account, [$proxy]];

        $member = new MemberUser('admin', ['ROLE_USER']);
        $memberWithPassword = new class('admin', ['ROLE_USER']) extends MemberUser implements PasswordAuthenticatedUserInterface {
            public function getPassword(): string
            {
                return 'hash';
            }
        };

        yield 'only the signed-in user has a password' => [$memberWithPassword, [$member]];
        yield 'only the account has a password' => [$member, [$memberWithPassword]];
    }

    #[Test]
    public function aUserThatSaysItIsTheAccountGetsItsUserEntity(): void
    {
        $guesser = $this->guesser(
            new InMemoryUser('admin', 'staff password', ['ROLE_ADMIN']),
            [
                'main' => self::userProvider([new InMemoryUser('admin', 'staff password', ['ROLE_ADMIN'])]),
            ],
            []
        );

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    /**
     * One person signs in through two user providers with different user classes: the signed-in user recognises its
     * counterpart.
     */
    #[Test]
    public function aUserThatSaysItIsAnAccountOfAnotherClassGetsItsUserEntity(): void
    {
        $account = new StaffUser('admin', ['ROLE_ADMIN'], 'hash');
        $user = static::createStubForIntersectionOfInterfaces([UserInterface::class, EquatableInterface::class]);
        $user->method('getUserIdentifier')
            ->willReturn('admin');
        $user->method('getRoles')
            ->willReturn(['ROLE_USER']);
        $user->method('isEqualTo')
            ->willReturnCallback(static fn (UserInterface $other): bool => $other instanceof StaffUser);
        $guesser = $this->guesser($user, [
            'main' => self::userProvider([$account]),
        ], []);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function aRequestOutsideAnyFirewallOnlyAsksThePasskeyUserProviders(): void
    {
        $member = new MemberUser('admin', ['ROLE_USER']);
        $security = static::createStub(Security::class);
        $security->method('getFirewallConfig')
            ->willReturn(null);
        $guesser = new CurrentUserEntityGuesser(
            self::tokenStorage($member),
            self::repository(),
            $security,
            new ServiceLocator([
                'main' => static fn (): UserProviderInterface => self::userProvider([
                    new StaffUser('admin', ['ROLE_ADMIN'], 'hash'),
                ]),
            ]),
            [self::userProvider([$member])]
        );

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function theFirewallIsIgnoredWhenTheGuesserIsBuiltWithoutItsUserProviders(): void
    {
        $member = new MemberUser('admin', ['ROLE_USER']);
        $security = static::createStub(Security::class);
        $security->method('getFirewallConfig')
            ->willReturn(new FirewallConfig('main', 'security.user_checker'));
        $guesser = new CurrentUserEntityGuesser(self::tokenStorage($member), self::repository(), $security);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function aNamesakeOfTheAccountOfAPasskeyUserProviderIsRefused(): void
    {
        $member = new MemberUser('admin', ['ROLE_USER']);
        $guesser = $this->guesser(
            $member,
            [
                'main' => self::userProvider([$member]),
            ],
            [self::userProvider([$member]), self::userProvider([new StaffUser('admin', ['ROLE_ADMIN'], 'hash')])]
        );

        $this->expectException(MissingUserEntityException::class);
        $this->expectExceptionMessage('Unable to find the user entity');

        $guesser->findUserEntity(new Request());
    }

    #[Test]
    public function aUserProviderThatDoesNotKnowTheNameIsIgnored(): void
    {
        $member = new MemberUser('admin', ['ROLE_USER']);
        $guesser = $this->guesser($member, [
            'main' => self::userProvider([]),
        ], [self::userProvider([]), self::userProvider([$member])]);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function theUserProviderOfAnotherFirewallIsNotAsked(): void
    {
        $guesser = $this->guesser(
            new MemberUser('admin', ['ROLE_USER']),
            [
                'other' => self::userProvider([new StaffUser('admin', ['ROLE_ADMIN'], 'hash')]),
            ],
            []
        );

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function theUserProviderOfTheFirewallIsAskedOnce(): void
    {
        $account = new StaffUser('admin', ['ROLE_ADMIN'], 'hash');
        $userProvider = static::createMock(UserProviderInterface::class);
        $userProvider->expects(static::once())
            ->method('loadUserByIdentifier')
            ->with('admin')
            ->willReturn($account);
        $guesser = $this->guesser($account, [
            'main' => $userProvider,
        ], [$userProvider]);

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function theUserIsNotComparedWhenTheGuesserIsBuiltWithoutTheUserProviders(): void
    {
        $guesser = new CurrentUserEntityGuesser(
            self::tokenStorage(new MemberUser('admin', ['ROLE_USER'])),
            self::repository()
        );

        static::assertSame('foo', $guesser->findUserEntity(new Request())->id);
    }

    #[Test]
    public function aVisitorIsRefused(): void
    {
        $guesser = new CurrentUserEntityGuesser(new TokenStorage(), self::repository());

        $this->expectException(MissingUserEntityException::class);
        $this->expectExceptionMessage('Unable to find the user entity');

        $guesser->findUserEntity(new Request());
    }

    #[Test]
    public function aUserWithoutUserEntityIsRefusedBeforeAnyUserProviderIsAsked(): void
    {
        $userProvider = static::createMock(UserProviderInterface::class);
        $userProvider->expects(static::never())
            ->method('loadUserByIdentifier');
        $guesser = $this->guesser(new MemberUser('mallory', ['ROLE_USER']), [
            'main' => $userProvider,
        ], [$userProvider]);

        $this->expectException(MissingUserEntityException::class);
        $this->expectExceptionMessage('Unable to find the user entity');

        $guesser->findUserEntity(new Request());
    }

    /**
     * The request is served by the "main" firewall.
     *
     * @param array<string, UserProviderInterface<UserInterface>> $firewallUserProviders
     * @param list<UserProviderInterface<UserInterface>> $passkeyUserProviders
     */
    private function guesser(
        UserInterface $signedInUser,
        array $firewallUserProviders,
        array $passkeyUserProviders
    ): CurrentUserEntityGuesser {
        $security = static::createStub(Security::class);
        $security->method('getFirewallConfig')
            ->willReturn(new FirewallConfig('main', 'security.user_checker'));
        $factories = [];
        foreach ($firewallUserProviders as $firewallName => $userProvider) {
            $factories[$firewallName] = static fn (): UserProviderInterface => $userProvider;
        }

        return new CurrentUserEntityGuesser(
            self::tokenStorage($signedInUser),
            self::repository(),
            $security,
            new ServiceLocator($factories),
            $passkeyUserProviders
        );
    }

    private static function tokenStorage(UserInterface $signedInUser): TokenStorage
    {
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken($signedInUser, 'main', $signedInUser->getRoles()));

        return $tokenStorage;
    }

    private static function repository(): PublicKeyCredentialUserEntityRepositoryInterface
    {
        return new class() implements PublicKeyCredentialUserEntityRepositoryInterface {
            public function findOneByUsername(string $username): ?PublicKeyCredentialUserEntity
            {
                return strtolower($username) === 'admin' ? PublicKeyCredentialUserEntity::create('admin', 'foo', 'Foo BAR') : null;
            }

            public function findOneByUserHandle(string $userHandle): ?PublicKeyCredentialUserEntity
            {
                return $userHandle === 'foo' ? PublicKeyCredentialUserEntity::create('admin', 'foo', 'Foo BAR') : null;
            }
        };
    }

    /**
     * @param list<UserInterface> $accounts
     *
     * @return UserProviderInterface<UserInterface>
     */
    private static function userProvider(array $accounts): UserProviderInterface
    {
        return new class($accounts) implements UserProviderInterface {
            /**
             * @param list<UserInterface> $accounts
             */
            public function __construct(
                private readonly array $accounts
            ) {
            }

            public function loadUserByIdentifier(string $identifier): UserInterface
            {
                foreach ($this->accounts as $account) {
                    if ($account->getUserIdentifier() === $identifier) {
                        return $account;
                    }
                }

                throw new UserNotFoundException();
            }

            public function refreshUser(UserInterface $user): UserInterface
            {
                return $this->loadUserByIdentifier($user->getUserIdentifier());
            }

            public function supportsClass(string $class): bool
            {
                return true;
            }
        };
    }
}
