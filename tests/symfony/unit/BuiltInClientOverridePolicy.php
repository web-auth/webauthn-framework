<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit;

use function is_array;
use LogicException;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Webauthn\Bundle\Policy\ClientOverridePolicy;

/**
 * The client override policy the bundle registers as a service, read from its service definition. The built-in options
 * builders of the firewall use it since the "client_override_policy" section was removed in 6.0.0.
 */
final class BuiltInClientOverridePolicy
{
    public static function create(): ClientOverridePolicy
    {
        $container = new ContainerBuilder();
        (new PhpFileLoader($container, new FileLocator(__DIR__ . '/../../../src/symfony/src/Resources/config')))
            ->load('services.php');
        $policies = $container->getDefinition(ClientOverridePolicy::class)
            ->getArgument(0);
        is_array($policies) || throw new LogicException('The client override policy service has no policy array.');

        /** @var array<string, array{enabled: bool, allowed_values?: list<string>}> $policies */
        return new ClientOverridePolicy($policies);
    }
}
