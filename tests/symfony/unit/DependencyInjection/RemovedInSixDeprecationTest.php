<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory;
use Webauthn\Bundle\Service\PublicKeyCredentialRequestOptionsFactory;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;
use Webauthn\Bundle\Service\WebauthnResponseVerifier;
use Webauthn\Bundle\WebauthnBundle;
use Webauthn\Stimulus\WebauthnStimulusBundle;

/**
 * 6.0.0 removes the "webauthn" firewall, deprecated since 5.2.0, and the web-auth/webauthn-stimulus Composer package,
 * deprecated since 5.3.0, which 5.x only announced in the documentation, and the services that only served the
 * firewall, the profiles and the "controllers" section. An application that still uses them gets a notice.
 *
 * @internal
 */
final class RemovedInSixDeprecationTest extends TestCase
{
    private const FIREWALL_DEPRECATION = 'Since web-auth/webauthn-symfony-bundle 5.2.0: The "webauthn" authenticator of the firewall at path "security.firewalls.main" is deprecated and will be removed in 6.0.0. Write an authenticator that returns a "Webauthn\Bundle\Security\Authentication\WebauthnPassport" and build its options endpoints with the autowired "Webauthn\Bundle\Service\WebauthnOptionsResponse"; see the "Firewall" and "Options Helpers" documentation.';

    private const STIMULUS_DEPRECATION = 'Since web-auth/webauthn-stimulus 5.3.0: The "Webauthn\Stimulus\WebauthnStimulusBundle" bundle of the "web-auth/webauthn-stimulus" Composer package is deprecated and will be removed in 6.0.0. Remove the bundle and the package, and install the npm package "@web-auth/webauthn-stimulus"; see the "Symfony UX" documentation.';

    #[Test]
    public function aFirewallThatDeclaresTheWebauthnAuthenticatorRaisesADeprecation(): void
    {
        $deprecations = $this->deprecationsOfTheFirewall([
            'webauthn' => [],
        ]);

        static::assertContains(self::FIREWALL_DEPRECATION, $deprecations);
    }

    #[Test]
    public function aFirewallWithoutTheWebauthnAuthenticatorRaisesNoDeprecation(): void
    {
        $deprecations = $this->deprecationsOfTheFirewall([
            'lazy' => true,
        ]);

        static::assertNotContains(self::FIREWALL_DEPRECATION, $deprecations);
    }

    #[Test]
    public function theStimulusBundleRaisesADeprecation(): void
    {
        $deprecations = $this->deprecationsOf(static function (): void {
            (new WebauthnStimulusBundle())->build(new ContainerBuilder());
        });

        static::assertSame([self::STIMULUS_DEPRECATION], $deprecations);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function servicesRemovedInSix(): iterable
    {
        yield 'the creation options factory' => [
            PublicKeyCredentialCreationOptionsFactory::class,
            'The "Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory" service is deprecated and will be removed in 6.0.0: it only serves the profiles, the "controllers" section and the "webauthn" firewall. Build the options with the autowired "Webauthn\Bundle\Service\WebauthnOptionsResponse".',
        ];
        yield 'the request options factory' => [
            PublicKeyCredentialRequestOptionsFactory::class,
            'The "Webauthn\Bundle\Service\PublicKeyCredentialRequestOptionsFactory" service is deprecated and will be removed in 6.0.0: it only serves the profiles, the "controllers" section and the "webauthn" firewall. Build the options with the autowired "Webauthn\Bundle\Service\WebauthnOptionsResponse".',
        ];
        yield 'the client override policy' => [
            ClientOverridePolicy::class,
            'The "Webauthn\Bundle\Policy\ClientOverridePolicy" service is deprecated and will be removed in 6.0.0: it only serves the profiles, the "controllers" section and the "webauthn" firewall. Give the options helpers the policy they apply with "withClientOverrides()".',
        ];
    }

    #[Test]
    #[DataProvider('servicesRemovedInSix')]
    public function aServiceRemovedInSixIsDeprecated(string $serviceId, string $expectedMessage): void
    {
        $definition = self::bundleServices()->getDefinition($serviceId);

        static::assertTrue($definition->isDeprecated());
        static::assertSame([
            'package' => 'web-auth/webauthn-symfony-bundle',
            'version' => '5.4.1',
            'message' => $expectedMessage,
        ], $definition->getDeprecation($serviceId));
    }

    #[Test]
    public function theOptionsAndVerificationHelpersAreNotDeprecated(): void
    {
        $container = self::bundleServices();

        static::assertFalse($container->getDefinition(WebauthnOptionsResponse::class)->isDeprecated());
        static::assertFalse($container->getDefinition(WebauthnResponseVerifier::class)->isDeprecated());
    }

    /**
     * @param array<string, mixed> $firewall
     * @return list<string>
     */
    private function deprecationsOfTheFirewall(array $firewall): array
    {
        $container = new ContainerBuilder();
        $securityExtension = new SecurityExtension();
        $container->registerExtension($securityExtension);
        (new WebauthnBundle())->build($container);
        $configuration = $securityExtension->getConfiguration([], $container);
        static::assertInstanceOf(ConfigurationInterface::class, $configuration);

        return $this->deprecationsOf(static function () use ($configuration, $firewall): void {
            (new Processor())->processConfiguration($configuration, [[
                'firewalls' => [
                    'main' => $firewall,
                ],
            ]]);
        });
    }

    /**
     * @param callable(): void $callback
     * @return list<string>
     */
    private function deprecationsOf(callable $callback): array
    {
        $deprecations = [];
        set_error_handler(static function (int $level, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $callback();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }

    private static function bundleServices(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        (new PhpFileLoader($container, new FileLocator(__DIR__ . '/../../../../src/symfony/src/Resources/config')))
            ->load('services.php');

        return $container;
    }
}
