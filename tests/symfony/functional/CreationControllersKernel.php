<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * The test application with the options storage of the bundle and two more creation controllers: `add_passkey`, behind
 * the `^/devices/add` access control, adds a credential to the account of the signed-in user, and `signup`, open to
 * visitors, guesses the user from the request body.
 */
final class CreationControllersKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-creation-controllers.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('creation-controllers') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('creation-controllers') . '/logs';
    }
}
