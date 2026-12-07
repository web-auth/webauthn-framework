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
        yield 'rp.name of a creation profile' => [
            [
                'creation_profiles' => [
                    'default' => [
                        'rp' => [
                            'id' => 'example.com',
                            'name' => 'My Application',
                        ],
                    ],
                ],
            ],
            'Unrecognized option "name" under "webauthn.creation_profiles.default.rp"',
        ];
        yield 'rp.icon of a creation profile' => [
            [
                'creation_profiles' => [
                    'default' => [
                        'rp' => [
                            'id' => 'example.com',
                            'icon' => 'https://example.com/icon.png',
                        ],
                    ],
                ],
            ],
            'Unrecognized option "icon" under "webauthn.creation_profiles.default.rp"',
        ];
        yield 'options_storage of a creation controller' => [
            [
                'controllers' => [
                    'creation' => [
                        'register' => [
                            'options_path' => '/register/options',
                            'result_path' => '/register',
                            'user_entity_guesser' => 'app.user_entity_guesser',
                            'options_storage' => 'app.options_storage',
                        ],
                    ],
                ],
            ],
            'Unrecognized option "options_storage" under "webauthn.controllers.creation.register"',
        ];
        yield 'options_storage of a request controller' => [
            [
                'controllers' => [
                    'request' => [
                        'login' => [
                            'options_path' => '/login/options',
                            'result_path' => '/login',
                            'options_storage' => 'app.options_storage',
                        ],
                    ],
                ],
            ],
            'Unrecognized option "options_storage" under "webauthn.controllers.request.login"',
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

    #[Test]
    public function aCreationProfileWithTheRelyingPartyIdOnlyIsAccepted(): void
    {
        $config = (new Processor())->processConfiguration(new Configuration('webauthn'), [
            [
                'creation_profiles' => [
                    'default' => [
                        'rp' => [
                            'id' => 'example.com',
                        ],
                    ],
                ],
            ],
        ]);

        static::assertIsArray($config['creation_profiles']);
        static::assertSame([
            'id' => 'example.com',
        ], $config['creation_profiles']['default']['rp']);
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
