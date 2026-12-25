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
 * The root "allowed_origins", "allow_subdomains" and "secured_rp_ids" nodes are removed. The verification helpers take
 * the allowed origins ("withAllowedOrigins()"); without any, a verifier only accepts an HTTPS origin on the host of the
 * request.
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
    }
}
