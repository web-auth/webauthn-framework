<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Webauthn\Bundle\DependencyInjection\Configuration;
use Webauthn\Bundle\WebauthnBundle;

/**
 * The options deprecated during 5.x are removed in 6.0.0: an application still setting them gets a configuration error
 * instead of a silently ignored value.
 *
 * @internal
 */
final class RemovedOptionsTest extends TestCase
{
    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function removedBundleOptions(): iterable
    {
        yield 'the creation profiles' => [
            [
                'creation_profiles' => [
                    'default' => [
                        'rp' => [
                            'id' => 'example.com',
                        ],
                    ],
                ],
            ],
            'Unrecognized option "creation_profiles" under "webauthn"',
        ];
        yield 'the request profiles' => [
            [
                'request_profiles' => [
                    'default' => [
                        'rp_id' => 'example.com',
                    ],
                ],
            ],
            'Unrecognized option "request_profiles" under "webauthn"',
        ];
        yield 'the client override policy' => [
            [
                'client_override_policy' => [
                    'extensions' => [
                        'enabled' => false,
                    ],
                ],
            ],
            'Unrecognized option "client_override_policy" under "webauthn"',
        ];
        yield 'the controllers section' => [
            [
                'controllers' => [
                    'enabled' => true,
                ],
            ],
            'Unrecognized option "controllers" under "webauthn"',
        ];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('removedBundleOptions')]
    public function aRemovedBundleOptionIsRefused(array $config, string $expectedMessage): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($expectedMessage);

        (new Processor())->processConfiguration(new Configuration('webauthn'), [$config]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function removedControllerFactories(): iterable
    {
        yield 'assertion controllers' => ['Webauthn\\Bundle\\Controller\\AssertionControllerFactory'];
        yield 'attestation controllers' => ['Webauthn\\Bundle\\Controller\\AttestationControllerFactory'];
    }

    /**
     * The factories built the controllers of the "controllers" section, removed in 6.0.0.
     */
    #[Test]
    #[DataProvider('removedControllerFactories')]
    public function aControllerFactoryIsRemoved(string $class): void
    {
        static::assertFalse(class_exists($class));
    }

    /**
     * The "webauthn" firewall, deprecated since 5.2.0 in favor of an authenticator of the application that returns a
     * WebauthnPassport, is removed in 6.0.0: the security bundle refuses a firewall that still declares it.
     */
    #[Test]
    public function theWebauthnFirewallIsRefused(): void
    {
        $container = new ContainerBuilder();
        $securityExtension = new SecurityExtension();
        $container->registerExtension($securityExtension);
        (new WebauthnBundle())->build($container);
        $configuration = $securityExtension->getConfiguration([], $container);
        static::assertInstanceOf(ConfigurationInterface::class, $configuration);

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Unrecognized option "webauthn" under "security.firewalls.main"');

        (new Processor())->processConfiguration($configuration, [[
            'firewalls' => [
                'main' => [
                    'webauthn' => [],
                ],
            ],
        ]]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function removedFirewallClasses(): iterable
    {
        yield 'the security factory' => ['Webauthn\\Bundle\\DependencyInjection\\Factory\\Security\\WebauthnFactory'];
        yield 'the services factory' => [
            'Webauthn\\Bundle\\DependencyInjection\\Factory\\Security\\WebauthnServicesFactory',
        ];
        yield 'the firewall configuration' => ['Webauthn\\Bundle\\Security\\WebauthnFirewallConfig'];
        yield 'the authenticator' => ['Webauthn\\Bundle\\Security\\Http\\Authenticator\\WebauthnAuthenticator'];
        yield 'the credentials' => [
            'Webauthn\\Bundle\\Security\\Http\\Authenticator\\Passport\\Credentials\\WebauthnCredentials',
        ];
        yield 'the assertion options controller' => ['Webauthn\\Bundle\\Controller\\AssertionRequestController'];
        yield 'the attestation options controller' => ['Webauthn\\Bundle\\Controller\\AttestationRequestController'];
        yield 'the result route controller' => ['Webauthn\\Bundle\\Controller\\DummyController'];
        yield 'the result route controller factory' => ['Webauthn\\Bundle\\Controller\\DummyControllerFactory'];
        yield 'the route compiler pass' => ['Webauthn\\Bundle\\DependencyInjection\\Compiler\\DynamicRouteCompilerPass'];
        yield 'the request options handler' => ['Webauthn\\Bundle\\Security\\Handler\\RequestOptionsHandler'];
        yield 'the default request options handler' => [
            'Webauthn\\Bundle\\Security\\Handler\\DefaultRequestOptionsHandler',
        ];
        yield 'the creation options handler' => ['Webauthn\\Bundle\\Security\\Handler\\CreationOptionsHandler'];
        yield 'the default creation options handler' => [
            'Webauthn\\Bundle\\Security\\Handler\\DefaultCreationOptionsHandler',
        ];
        yield 'the default success handler of the firewall' => [
            'Webauthn\\Bundle\\Security\\Handler\\DefaultSuccessHandler',
        ];
        yield 'the default failure handler of the firewall' => [
            'Webauthn\\Bundle\\Security\\Handler\\DefaultFailureHandler',
        ];
        yield 'the built-in creation options builder' => [
            'Webauthn\\Bundle\\CredentialOptionsBuilder\\ProfileBasedCreationOptionsBuilder',
        ];
        yield 'the built-in request options builder' => [
            'Webauthn\\Bundle\\CredentialOptionsBuilder\\ProfileBasedRequestOptionsBuilder',
        ];
    }

    /**
     * These classes only served the "webauthn" firewall. The options and verification helpers, the WebauthnPassport
     * and the WebauthnBadge, the SuccessHandler and FailureHandler interfaces of the helpers stay.
     */
    #[Test]
    #[DataProvider('removedFirewallClasses')]
    public function aClassOfTheFirewallIsRemoved(string $class): void
    {
        static::assertFalse(class_exists($class) || interface_exists($class));
    }
}
