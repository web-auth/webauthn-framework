<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * The test application with the options storage of the bundle, which finds the options by their challenge.
 */
final class SessionStorageKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-session-storage.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('session-storage') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('session-storage') . '/logs';
    }
}
