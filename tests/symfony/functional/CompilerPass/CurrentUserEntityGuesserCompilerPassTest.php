<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\CompilerPass;

use Matthias\SymfonyDependencyInjectionTest\PhpUnit\AbstractCompilerPassTestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\Bundle\DependencyInjection\Compiler\CurrentUserEntityGuesserCompilerPass;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;

/**
 * @internal
 */
final class CurrentUserEntityGuesserCompilerPassTest extends AbstractCompilerPassTestCase
{
    /**
     * The "dev" firewall has no user provider.
     */
    #[Test]
    public function theGuesserReceivesTheUserProvidersOfTheFirewalls(): void
    {
        // Given
        $this->setDefinition(CurrentUserEntityGuesser::class, new Definition(CurrentUserEntityGuesser::class));
        $this->setDefinition('security.firewall.config', (new Definition())->setAbstract(true));
        $this->setDefinition('users', new Definition());
        $this->setDefinition('members', new Definition());
        $this->setParameter('security.firewalls', ['main', 'api', 'members', 'dev']);
        $this->setFirewallConfig('main', 'users');
        $this->setFirewallConfig('api', 'members');
        $this->setFirewallConfig('members', 'members');
        $this->setDefinition('security.firewall.map.config.dev', new ChildDefinition('security.firewall.config'));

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
}
