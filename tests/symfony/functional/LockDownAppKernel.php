<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

final class LockDownAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-lockdown.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('lockdown') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('lockdown') . '/logs';
    }
}
