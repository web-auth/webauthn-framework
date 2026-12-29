<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use function in_array;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\Bundle\Controller\AllowedOriginsController;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\SaveableInMemoryCredentialRepository;
use Webauthn\Tests\SpcCeremonyFixture;

final class SpcAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $environment = $this->getEnvironment();
        $loader->load(static function (ContainerBuilder $container) use ($environment): void {
            $container->register('test.spc_clock', MockClock::class)->setArguments([SpcCeremonyFixture::CLOCK])->setPublic(true);
            $container->register(SpcEnrollmentController::class)->setAutowired(true)->setPublic(true)
                ->setArgument('$credentials', new Reference(SaveableInMemoryCredentialRepository::class));
            $container->register(SaveableInMemoryCredentialRepository::class)->setPublic(true);
            $container->register('test.spc_origin_document', AllowedOriginsController::class)
                ->setArguments([['https://checkout.example.test']])->setPublic(true);
            $container->loadFromExtension('framework', [
                'router' => [
                    'resource' => '%kernel.project_dir%/tests/symfony/config/routing-spc.php',
                ],
            ]);
            $container->loadFromExtension('webauthn', [
                'clock' => 'test.spc_clock',
                'ceremony_origin_pinning' => true,
            ]);
            if (str_starts_with($environment, 'spc_routes_')) {
                $origins = in_array($environment, ['spc_routes_none', 'spc_routes_custom'], true) ? [] : ['https://published.example.test'];
                // Replace the parent test application's list before the WebAuthn routing compiler pass reads it.
                $container->addCompilerPass(new class($origins) implements CompilerPassInterface {
                    public function __construct(
                        private readonly array $origins
                    ) {
                    }

                    public function process(ContainerBuilder $container): void
                    {
                        $container->setParameter('webauthn.related_origins.origins', $this->origins);
                    }
                }, PassConfig::TYPE_BEFORE_OPTIMIZATION, 1000);
            }
        });
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('spc-bundle') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('spc-bundle') . '/logs';
    }
}
