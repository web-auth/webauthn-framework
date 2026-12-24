<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * Application whose "main" firewall names the "everybody" user provider, a chain that asks the "staff" in-memory
 * provider before "default". The user entity repository only knows the accounts of "default": the "operator" account of
 * "staff" has no user entity. Its configuration is loaded last so that it replaces the provider of the firewall.
 */
final class ChainedUserProvidersAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-chained-user-providers.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('chained-user-providers') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('chained-user-providers') . '/logs';
    }
}
