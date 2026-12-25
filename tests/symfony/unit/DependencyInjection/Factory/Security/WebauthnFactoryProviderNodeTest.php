<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection\Factory\Security;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnServicesFactory;

/**
 * Symfony gives an authenticator the user provider named by the "provider" node of its configuration. The
 * "user_provider" node, deprecated in 5.4.0, and the "secured_rp_ids" node, deprecated in 5.2.0, are removed: both
 * are refused as unrecognized options.
 *
 * @internal
 */
final class WebauthnFactoryProviderNodeTest extends TestCase
{
    #[Test]
    public function theProviderNodeIsNotSetByDefault(): void
    {
        $deprecations = [];
        $config = $this->process([], $deprecations);

        static::assertArrayNotHasKey('provider', $config);
        static::assertArrayNotHasKey('user_provider', $config);
        static::assertArrayNotHasKey('secured_rp_ids', $config);
        static::assertSame([], $deprecations);
    }

    #[Test]
    public function theProviderNodeIsKept(): void
    {
        $deprecations = [];
        $config = $this->process([
            'provider' => 'passkeys',
        ], $deprecations);

        static::assertSame('passkeys', $config['provider']);
        static::assertSame([], $deprecations);
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('removedNodes')]
    public function aRemovedNodeIsRefused(array $config, string $message): void
    {
        $deprecations = [];

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        $this->process($config, $deprecations);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function removedNodes(): iterable
    {
        yield 'user provider' => [
            [
                'user_provider' => 'passkeys',
            ],
            'Unrecognized option "user_provider" under "webauthn"',
        ];
        yield 'user provider next to the provider' => [
            [
                'provider' => 'passkeys',
                'user_provider' => 'legacy',
            ],
            'Unrecognized option "user_provider" under "webauthn"',
        ];
        yield 'secured Relying Party IDs' => [
            [
                'secured_rp_ids' => ['localhost'],
            ],
            'Unrecognized option "secured_rp_ids" under "webauthn"',
        ];
    }

    /**
     * @param array<string, mixed> $config
     * @param array<string> $deprecations
     * @return array<string, mixed>
     */
    private function process(array $config, array &$deprecations): array
    {
        $treeBuilder = new TreeBuilder('webauthn');
        (new WebauthnFactory(new WebauthnServicesFactory()))->addConfiguration($treeBuilder->getRootNode());

        set_error_handler(static function (int $type, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);
        try {
            return (new Processor())->process($treeBuilder->buildTree(), [$config]);
        } finally {
            restore_error_handler();
        }
    }
}
