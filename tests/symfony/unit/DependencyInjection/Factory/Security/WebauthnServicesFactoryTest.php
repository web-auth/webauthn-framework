<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection\Factory\Security;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnServicesFactory;

/**
 * The ceremony step managers of a firewall are built by {@see \Webauthn\CeremonyStep\CeremonyStepManagerFactory}
 * without argument when the firewall sets no `secured_rp_ids`, so that they keep the allowed origins of the bundle.
 * The deprecated `secured_rp_ids` of a firewall that sets some are still passed on.
 *
 * @internal
 */
final class WebauthnServicesFactoryTest extends TestCase
{
    #[Test]
    #[DataProvider('ceremonies')]
    public function aFirewallWithoutSecuredRpIdsPassesNoArgumentToTheCeremony(string $ceremony): void
    {
        $container = new ContainerBuilder();

        $this->createValidator($container, $ceremony, []);

        static::assertSame([], $this->ceremonyStepManagerArguments($container, $ceremony));
    }

    #[Test]
    #[DataProvider('ceremonies')]
    public function aFirewallWithSecuredRpIdsStillPassesThemToTheCeremony(string $ceremony): void
    {
        $container = new ContainerBuilder();

        $this->createValidator($container, $ceremony, ['localhost']);

        static::assertSame([['localhost']], $this->ceremonyStepManagerArguments($container, $ceremony));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function ceremonies(): iterable
    {
        yield 'request' => ['request'];
        yield 'creation' => ['creation'];
    }

    /**
     * @param string[] $securedRpIds
     */
    private function createValidator(ContainerBuilder $container, string $ceremony, array $securedRpIds): void
    {
        $factory = new WebauthnServicesFactory();
        if ($ceremony === 'request') {
            $factory->createAuthenticatorAssertionResponseValidator($container, 'main', $securedRpIds);

            return;
        }
        $factory->createAuthenticatorAttestationResponseValidator($container, 'main', $securedRpIds);
    }

    /**
     * @return array<array-key, mixed>
     */
    private function ceremonyStepManagerArguments(ContainerBuilder $container, string $ceremony): array
    {
        return $container
            ->getDefinition(WebauthnFactory::CEREMONY_STEP_MANAGER_ID_PREFIX . $ceremony . '.main')
            ->getArguments();
    }
}
