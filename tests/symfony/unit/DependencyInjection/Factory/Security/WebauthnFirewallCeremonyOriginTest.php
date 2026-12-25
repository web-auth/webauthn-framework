<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection\Factory\Security;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnServicesFactory;
use Webauthn\CeremonyStep\CeremonyStep;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\CheckAllowedOrigins;
use Webauthn\CeremonyStep\CheckSameOrigin;

/**
 * The ceremonies of the webauthn firewall check the origin as every other ceremony without allowed origins: only an
 * HTTPS origin on the host of the request is accepted (CheckSameOrigin). Until the removal of the "secured_rp_ids"
 * node, the firewall passed its value, an empty list by default, as the allowed origins of the call, which kept the
 * Relying Party ID check of 5.x.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1021
 * @internal
 */
final class WebauthnFirewallCeremonyOriginTest extends TestCase
{
    #[Test]
    public function theRequestCeremonyOfTheFirewallOnlyAcceptsTheOriginOfTheRequest(): void
    {
        // Given
        $container = new ContainerBuilder();

        // When
        self::createFirewall($container);
        $ceremony = self::build($container, 'request.main', 'requestCeremony');

        // Then
        static::assertInstanceOf(CheckSameOrigin::class, self::originCheckOf($ceremony));
    }

    #[Test]
    public function theCreationCeremonyOfTheFirewallOnlyAcceptsTheOriginOfTheRequest(): void
    {
        // Given
        $container = new ContainerBuilder();

        // When
        self::createFirewall($container);
        $ceremony = self::build($container, 'creation.main', 'creationCeremony');

        // Then
        static::assertInstanceOf(CheckSameOrigin::class, self::originCheckOf($ceremony));
    }

    #[Test]
    public function theAllowedOriginsOfTheFactoryStillApplyToTheCeremoniesOfTheFirewall(): void
    {
        // Given
        $container = new ContainerBuilder();
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins(['https://example.com']);

        // When
        self::createFirewall($container);
        $ceremony = self::build($container, 'request.main', 'requestCeremony', $factory);

        // Then
        static::assertInstanceOf(CheckAllowedOrigins::class, self::originCheckOf($ceremony));
    }

    /**
     * Declares the services of a "main" firewall with the default configuration of the webauthn authenticator.
     */
    private static function createFirewall(ContainerBuilder $container): void
    {
        $treeBuilder = new TreeBuilder('webauthn');
        $factory = new WebauthnFactory(new WebauthnServicesFactory());
        $factory->addConfiguration($treeBuilder->getRootNode());
        /** @var array{success_handler: string, failure_handler: string, authentication: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}, registration: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, hide_existing_credentials: bool, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}} $config */
        $config = (new Processor())->process($treeBuilder->buildTree(), [[]]);
        $factory->createAuthenticator($container, 'main', $config, 'security.user.provider.concrete.default');
    }

    /**
     * Builds the ceremony the way the container does: the factory method named by the definition, called with the
     * arguments of the definition.
     */
    private static function build(
        ContainerBuilder $container,
        string $suffix,
        string $method,
        CeremonyStepManagerFactory $factory = new CeremonyStepManagerFactory(),
    ): CeremonyStepManager {
        $definition = $container->getDefinition(WebauthnFactory::CEREMONY_STEP_MANAGER_ID_PREFIX . $suffix);
        static::assertSame($method, $definition->getFactory()[1] ?? null);
        $ceremony = $factory->{$method}(...$definition->getArguments());
        static::assertInstanceOf(CeremonyStepManager::class, $ceremony);

        return $ceremony;
    }

    private static function originCheckOf(CeremonyStepManager $ceremonyStepManager): CeremonyStep
    {
        /** @var list<CeremonyStep> $steps */
        $steps = (new ReflectionProperty(CeremonyStepManager::class, 'steps'))->getValue($ceremonyStepManager);
        foreach ($steps as $step) {
            if ($step instanceof CheckSameOrigin || $step instanceof CheckAllowedOrigins) {
                return $step;
            }
        }
        static::fail('The ceremony has no origin check.');
    }
}
