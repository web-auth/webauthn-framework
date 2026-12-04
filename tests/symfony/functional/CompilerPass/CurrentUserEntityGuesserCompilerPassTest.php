<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\CompilerPass;

use Matthias\SymfonyDependencyInjectionTest\PhpUnit\AbstractCompilerPassTestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\Bundle\DependencyInjection\Compiler\CurrentUserEntityGuesserCompilerPass;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;

/**
 * @internal
 */
final class CurrentUserEntityGuesserCompilerPassTest extends AbstractCompilerPassTestCase
{
    /**
     * The "main" and "api" firewalls have a WebAuthn authenticator. The one of "api" has its own user provider. The
     * "dev" firewall has no user provider.
     */
    #[Test]
    public function theGuesserReceivesTheUserProvidersOfTheFirewallsAndOfTheirWebauthnAuthenticators(): void
    {
        // Given
        $this->setDefinition(CurrentUserEntityGuesser::class, new Definition(CurrentUserEntityGuesser::class));
        $this->setDefinition('security.firewall.config', (new Definition())->setAbstract(true));
        $this->setDefinition(
            WebauthnFactory::AUTHENTICATOR_DEFINITION_ID,
            (new Definition())->setAbstract(true)
        );
        $this->setDefinition('users', new Definition());
        $this->setDefinition('members', new Definition());
        $this->setDefinition('staff', new Definition());
        $this->setParameter('security.firewalls', ['main', 'api', 'members', 'dev']);
        $this->setFirewallConfig('main', 'users');
        $this->setFirewallConfig('api', 'members');
        $this->setFirewallConfig('members', 'members');
        $this->setDefinition('security.firewall.map.config.dev', new ChildDefinition('security.firewall.config'));
        $this->setWebauthnAuthenticator('main', 'users');
        $this->setWebauthnAuthenticator('api', 'staff');

        // When
        $this->compile();

        // Then
        $this->assertContainerBuilderHasServiceDefinitionWithServiceLocatorArgument(
            CurrentUserEntityGuesser::class,
            '$firewallUserProviders',
            [
                'main' => new Reference('users'),
                'api' => new Reference('members'),
                'members' => new Reference('members'),
            ]
        );
        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            CurrentUserEntityGuesser::class,
            '$passkeyUserProviders',
            new IteratorArgument([new Reference('users'), new Reference('staff')])
        );
    }

    #[Test]
    public function theGuesserIsLeftUntouchedWithoutTheSecurityBundle(): void
    {
        // Given
        $this->setDefinition(CurrentUserEntityGuesser::class, new Definition(CurrentUserEntityGuesser::class));

        // When
        $this->compile();

        // Then
        static::assertSame([], $this->container->getDefinition(CurrentUserEntityGuesser::class)->getArguments());
    }

    protected function registerCompilerPass(ContainerBuilder $container): void
    {
        $container->addCompilerPass(
            new CurrentUserEntityGuesserCompilerPass(),
            PassConfig::TYPE_BEFORE_OPTIMIZATION,
            0
        );
    }

    /**
     * The security extension declares the configuration of a firewall this way.
     */
    private function setFirewallConfig(string $firewallName, string $userProviderId): void
    {
        $this->setDefinition(
            'security.firewall.map.config.' . $firewallName,
            (new ChildDefinition('security.firewall.config'))->replaceArgument(5, $userProviderId)
        );
    }

    /**
     * The WebAuthn authenticator factory declares the authenticator of a firewall this way.
     */
    private function setWebauthnAuthenticator(string $firewallName, string $userProviderId): void
    {
        $this->setDefinition(
            WebauthnFactory::AUTHENTICATOR_ID_PREFIX . $firewallName,
            (new ChildDefinition(WebauthnFactory::AUTHENTICATOR_DEFINITION_ID))->replaceArgument(
                1,
                new Reference($userProviderId)
            )
        );
    }
}
