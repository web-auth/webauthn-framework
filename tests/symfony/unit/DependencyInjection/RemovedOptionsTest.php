<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Configuration;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnServicesFactory;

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
     * The factories built the controllers of the "controllers" section, removed in 6.0.0. The firewall builds its
     * options controllers without them.
     */
    #[Test]
    #[DataProvider('removedControllerFactories')]
    public function aControllerFactoryIsRemoved(string $class): void
    {
        static::assertFalse(class_exists($class));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function removedFirewallOptions(): iterable
    {
        yield 'the profile of the authentication' => [
            [
                'authentication' => [
                    'profile' => 'default',
                ],
            ],
            'Unrecognized option "profile" under "webauthn.authentication"',
        ];
        yield 'the profile of the registration' => [
            [
                'registration' => [
                    'profile' => 'default',
                ],
            ],
            'Unrecognized option "profile" under "webauthn.registration"',
        ];
    }

    /**
     * The firewall had a "profile" node naming one of the profiles of the bundle, removed in 6.0.0 with them. Its
     * built-in options builders use the values of the former "default" profile; "options_builder" names another one.
     *
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('removedFirewallOptions')]
    public function aRemovedFirewallOptionIsRefused(array $config, string $expectedMessage): void
    {
        $treeBuilder = new TreeBuilder('webauthn');
        (new WebauthnFactory(new WebauthnServicesFactory()))->addConfiguration($treeBuilder->getRootNode());

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($expectedMessage);

        (new Processor())->process($treeBuilder->buildTree(), [$config]);
    }

    #[Test]
    public function theOptionsStorageOfTheFirewallIsRefused(): void
    {
        $treeBuilder = new TreeBuilder('webauthn');
        (new WebauthnFactory(new WebauthnServicesFactory()))->addConfiguration($treeBuilder->getRootNode());

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Unrecognized option "options_storage" under "webauthn"');

        (new Processor())->process($treeBuilder->buildTree(), [[
            'options_storage' => 'app.options_storage',
        ]]);
    }

    #[Test]
    public function theFirewallIsAcceptedWithoutOptionsStorage(): void
    {
        $treeBuilder = new TreeBuilder('webauthn');
        (new WebauthnFactory(new WebauthnServicesFactory()))->addConfiguration($treeBuilder->getRootNode());

        $config = (new Processor())->process($treeBuilder->buildTree(), [[]]);

        static::assertArrayNotHasKey('options_storage', $config);
        static::assertSame(WebauthnFactory::DEFAULT_FAILURE_HANDLER_SERVICE, $config['failure_handler']);
    }
}
