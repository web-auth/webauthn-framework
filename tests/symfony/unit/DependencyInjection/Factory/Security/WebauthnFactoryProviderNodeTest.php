<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection\Factory\Security;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnFactory;
use Webauthn\Bundle\DependencyInjection\Factory\Security\WebauthnServicesFactory;

/**
 * Symfony gives an authenticator the user provider named by the "provider" node of its configuration. The deprecated
 * "user_provider" node is copied to it, unless "provider" is set as well.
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
        static::assertNull($config['user_provider']);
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

    #[Test]
    public function theDeprecatedUserProviderNodeIsCopiedToTheProviderNode(): void
    {
        $deprecations = [];
        $config = $this->process([
            'user_provider' => 'passkeys',
        ], $deprecations);

        static::assertSame('passkeys', $config['provider']);
        static::assertCount(1, $deprecations);
        static::assertStringContainsString(
            'The child node "user_provider" at path "webauthn" is deprecated. Please use "provider" instead.',
            $deprecations[0]
        );
    }

    #[Test]
    public function theProviderNodeWinsOverTheDeprecatedUserProviderNode(): void
    {
        $deprecations = [];
        $config = $this->process([
            'provider' => 'passkeys',
            'user_provider' => 'legacy',
        ], $deprecations);

        static::assertSame('passkeys', $config['provider']);
        static::assertCount(1, $deprecations);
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
