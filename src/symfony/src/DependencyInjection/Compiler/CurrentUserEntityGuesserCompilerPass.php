<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection\Compiler;

use function is_string;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\ServiceLocatorTagPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;

/**
 * Gives CurrentUserEntityGuesser the user provider a credential signs in with: the provider of each firewall, by
 * firewall name.
 *
 * The security extension declares the configuration of a firewall as a child definition whose sixth argument is the
 * service ID of its user provider.
 */
final class CurrentUserEntityGuesserCompilerPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (
            ! $container->hasDefinition(CurrentUserEntityGuesser::class)
            || ! $container->hasParameter('security.firewalls')
        ) {
            return;
        }

        $firewallUserProviders = [];
        /** @var string[] $firewallNames */
        $firewallNames = $container->getParameter('security.firewalls');
        foreach ($firewallNames as $firewallName) {
            $firewallConfigId = 'security.firewall.map.config.' . $firewallName;
            if ($container->hasDefinition($firewallConfigId)) {
                $userProviderId = $container->getDefinition($firewallConfigId)
                    ->getArguments()['index_5'] ?? null;
                if (is_string($userProviderId)) {
                    $firewallUserProviders[$firewallName] = new Reference($userProviderId);
                }
            }
        }

        $container->getDefinition(CurrentUserEntityGuesser::class)
            ->setArgument('$firewallUserProviders', ServiceLocatorTagPass::register($container, $firewallUserProviders));
    }
}
