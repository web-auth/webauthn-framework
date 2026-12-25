<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;

/**
 * Test application whose firewall requires user verification. The options are kept by the session storage of the
 * bundle, which finds them by their challenge.
 */
final class OptionsScopeAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(__DIR__ . '/../config/config-options-scope.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('options-scope') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('options-scope') . '/logs';
    }
}
