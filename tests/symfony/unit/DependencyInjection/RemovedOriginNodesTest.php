<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Configuration;

/**
 * The root "allowed_origins", "allow_subdomains" and "secured_rp_ids" nodes, and the "secured_rp_ids" node of the
 * controllers, are removed. The verification helpers take the allowed origins ("withAllowedOrigins()"); without any,
 * a verifier only accepts an HTTPS origin on the host of the request. The controllers keep their own
 * "allowed_origins" and "allow_subdomains".
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1021
 * @internal
 */
final class RemovedOriginNodesTest extends TestCase
{
    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('removedNodes')]
    public function aRemovedNodeIsRefused(array $config, string $message): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        (new Processor())->processConfiguration(new Configuration('webauthn'), [$config]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function removedNodes(): iterable
    {
        yield 'allowed origins' => [
            [
                'allowed_origins' => ['https://example.com'],
            ],
            'Unrecognized option "allowed_origins" under "webauthn"',
        ];
        yield 'subdomains of the allowed origins' => [
            [
                'allow_subdomains' => true,
            ],
            'Unrecognized option "allow_subdomains" under "webauthn"',
        ];
        yield 'secured Relying Party IDs' => [
            [
                'secured_rp_ids' => ['localhost'],
            ],
            'Unrecognized option "secured_rp_ids" under "webauthn"',
        ];
        yield 'secured Relying Party IDs of a creation controller' => [
            [
                'controllers' => [
                    'creation' => [
                        'test' => [
                            'options_path' => '/register/options',
                            'result_path' => '/register',
                            'user_entity_guesser' => 'app.user_entity_guesser',
                            'secured_rp_ids' => ['localhost'],
                        ],
                    ],
                ],
            ],
            'Unrecognized option "secured_rp_ids" under "webauthn.controllers.creation.test"',
        ];
        yield 'secured Relying Party IDs of a request controller' => [
            [
                'controllers' => [
                    'request' => [
                        'test' => [
                            'options_path' => '/login/options',
                            'result_path' => '/login',
                            'secured_rp_ids' => ['localhost'],
                        ],
                    ],
                ],
            ],
            'Unrecognized option "secured_rp_ids" under "webauthn.controllers.request.test"',
        ];
    }

    #[Test]
    public function theControllersKeepTheirOwnAllowedOrigins(): void
    {
        $config = (new Processor())->processConfiguration(new Configuration('webauthn'), [[
            'controllers' => [
                'request' => [
                    'test' => [
                        'options_path' => '/login/options',
                        'result_path' => '/login',
                        'allowed_origins' => ['https://example.com'],
                        'allow_subdomains' => true,
                    ],
                ],
            ],
        ]]);

        static::assertSame(['https://example.com'], $config['controllers']['request']['test']['allowed_origins']);
        static::assertTrue($config['controllers']['request']['test']['allow_subdomains']);
    }
}
