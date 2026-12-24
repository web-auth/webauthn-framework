<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * Application whose "main" firewall names the "staff" in-memory user provider, while its "webauthn" authenticator
 * names "default", the provider of the accounts that have a user entity. Its configuration is loaded last so that it
 * replaces the provider of the firewall.
 */
final class AuthenticatorUserProviderAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-authenticator-user-provider.yml');
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/webauthn-authenticator-user-provider/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/webauthn-authenticator-user-provider/logs';
    }
}
