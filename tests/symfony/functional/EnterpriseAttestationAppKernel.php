<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Webauthn\Tests\PackedAttestationFixture;

/**
 * Test application of an organization that manages the authenticators of its users: the default creation profile
 * requests enterprise attestation and the root CA of the organization is pinned with
 * "metadata.enterprise_attestation_trust_anchors". The metadata list the model with the root CA of its maker, and no
 * client override policy is configured: the default policy of the bundle applies. Next to the firewall registration,
 * the `signup` creation controller is open to visitors. The options are kept by the session storage of the bundle.
 */
final class EnterpriseAttestationAppKernel extends AppKernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        parent::registerContainerConfiguration($loader);
        $loader->load(static function (ContainerBuilder $container): void {
            $container->setParameter(
                'enterprise_attestation.organization_root_ca',
                PackedAttestationFixture::rootCertificate(PackedAttestationFixture::ORGANIZATION)
            );
        });
        $loader->load(__DIR__ . '/../config/config-enterprise-attestation.yml');
    }

    public function getCacheDir(): string
    {
        return $this->checkoutTemporaryDirectory('enterprise-attestation') . '/cache/' . $this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return $this->checkoutTemporaryDirectory('enterprise-attestation') . '/logs';
    }
}
