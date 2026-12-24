<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * Application with a "members" user provider next to "default", the provider the passkeys of the "main" firewall sign
 * in with. The members sign in with a password, either on the "main" firewall or on a "members" firewall of their
 * own, and the member "admin" is the namesake of the fixture user "admin". Each firewall serves a creation controller
 * that adds a credential to the account of the signed-in user. The configuration is loaded first so that the
 * "members" firewall comes before "main", which matches every path.
 */
final class MembersUserProviderAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        $loader->load(__DIR__ . '/../config/config-members-user-provider.yml');
        parent::registerContainerConfiguration($loader);
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('members-user-provider') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('members-user-provider') . '/logs';
    }
}
