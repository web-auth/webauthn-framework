<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Guesser;

use Psr\Container\ContainerInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\EquatableInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;
use Webauthn\Bundle\Exception\MissingUserEntityException;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Guesses the user entity of a registration from the signed-in user.
 *
 * The user entity is found by the identifier of the signed-in user, and an identifier is unique within one user
 * provider only. A credential registered for the entity signs in the account that a user provider loads for the name of
 * the entity: for the authenticators of the application that use a WebAuthn passport, the provider of the firewall.
 * When another authenticator has its own user provider, the signed-in user can be a namesake of that account. The
 * entity is therefore refused to a signed-in user that is not the account this provider loads for it. A provider that
 * does not know the name signs nobody in and is ignored.
 *
 * The signed-in user is the loaded account when both are the same object. Otherwise it decides itself when it
 * implements EquatableInterface. Otherwise one must be an instance of the class of the other, and both must have the
 * same identifier, roles and, when they have one, password: what Symfony requires of the user of a session, which it
 * signs out on any other change. A provider therefore never causes the refusal of a user it signed in. A user of
 * another class cannot be told apart from a namesake: an application where one person signs in through several
 * providers states it with EquatableInterface, or uses its own guesser.
 */
final readonly class CurrentUserEntityGuesser implements UserEntityGuesser
{
    /**
     * @param ContainerInterface|null $firewallUserProviders the user provider of each firewall, by firewall name
     */
    public function __construct(
        private TokenStorageInterface $tokenStorage,
        private PublicKeyCredentialUserEntityRepositoryInterface $userEntityRepository,
        private ?Security $security = null,
        private ?ContainerInterface $firewallUserProviders = null,
    ) {
    }

    public function findUserEntity(Request $request): PublicKeyCredentialUserEntity
    {
        $user = $this->tokenStorage->getToken()?->getUser();
        $user !== null || throw MissingUserEntityException::create('Unable to find the user entity');
        $userEntity = $this->userEntityRepository->findOneByUsername($user->getUserIdentifier());
        $userEntity !== null || throw MissingUserEntityException::create('Unable to find the user entity');
        $userProvider = $this->getUserProvider($request);
        $userProvider === null || $this->isAccountOf(
            $user,
            $userEntity,
            $userProvider
        ) || throw MissingUserEntityException::create('Unable to find the user entity');

        return $userEntity;
    }

    /**
     * @return UserProviderInterface<UserInterface>|null
     */
    private function getUserProvider(Request $request): ?UserProviderInterface
    {
        $firewallName = $this->security?->getFirewallConfig($request)?->getName();
        if ($firewallName === null || $this->firewallUserProviders?->has($firewallName) !== true) {
            return null;
        }
        /** @var UserProviderInterface<UserInterface> $userProvider */
        $userProvider = $this->firewallUserProviders->get($firewallName);

        return $userProvider;
    }

    /**
     * @param UserProviderInterface<UserInterface> $userProvider
     */
    private function isAccountOf(
        UserInterface $user,
        PublicKeyCredentialUserEntity $userEntity,
        UserProviderInterface $userProvider
    ): bool {
        try {
            $account = $userProvider->loadUserByIdentifier($userEntity->name);
        } catch (UserNotFoundException) {
            return true;
        }
        if ($account === $user) {
            return true;
        }
        if ($user instanceof EquatableInterface) {
            return $user->isEqualTo($account);
        }
        if (! $account instanceof $user && ! $user instanceof $account) {
            return false;
        }
        if ($user->getUserIdentifier() !== $account->getUserIdentifier()) {
            return false;
        }
        if (
            $user instanceof PasswordAuthenticatedUserInterface
            && $account instanceof PasswordAuthenticatedUserInterface
            && $user->getPassword() !== $account->getPassword()
        ) {
            return false;
        }

        return array_diff($user->getRoles(), $account->getRoles()) === []
            && array_diff($account->getRoles(), $user->getRoles()) === [];
    }
}
