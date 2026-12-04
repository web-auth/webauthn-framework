<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection\Compiler;

use function is_string;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\ServiceLocatorTagPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;

/**
 * Gives CurrentUserEntityGuesser the user providers a credential signs in with: the provider of each firewall, by
 * firewall name, and the provider of the WebAuthn authenticator of each firewall that has one, which can differ from
 * the provider of its firewall.
 *
 * The security extension declares the configuration of a firewall as a child definition whose sixth argument is the
 * service ID of its user provider, and the WebAuthn authenticator of a firewall as a child definition whose second
 * argument refers to its user provider.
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
        $passkeyUserProviders = [];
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
            $authenticatorId = WebauthnFactory::AUTHENTICATOR_ID_PREFIX . $firewallName;
            if ($container->hasDefinition($authenticatorId)) {
                $userProvider = $container->getDefinition($authenticatorId)
                    ->getArguments()['index_1'] ?? null;
                if ($userProvider instanceof Reference) {
                    $passkeyUserProviders[(string) $userProvider] = $userProvider;
                }
            }
        }

        $container->getDefinition(CurrentUserEntityGuesser::class)
            ->setArgument('$firewallUserProviders', ServiceLocatorTagPass::register($container, $firewallUserProviders))
            ->setArgument('$passkeyUserProviders', new IteratorArgument(array_values($passkeyUserProviders)));
    }
}
