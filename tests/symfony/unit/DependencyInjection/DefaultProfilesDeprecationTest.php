<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Configuration;

/**
 * The bundle gives the "default" creation and request profiles to a configuration that does not write them. That
 * default must not raise the deprecations of the creation_profiles and request_profiles sections, nor the one of the
 * rp.name node: an application cannot silence a notice about a section it does not write.
 *
 * @internal
 */
final class DefaultProfilesDeprecationTest extends TestCase
{
    private const CREATION_PROFILES_DEPRECATION = 'Since web-auth/webauthn-symfony-bundle 5.4.0: The "creation_profiles" YAML section is deprecated and will be removed in 6.0. Use the autowired "Webauthn\Bundle\Service\WebauthnOptionsResponse::forCreation()" helper from a controller of your own; see the "Options Helpers" documentation.';

    private const REQUEST_PROFILES_DEPRECATION = 'Since web-auth/webauthn-symfony-bundle 5.4.0: The "request_profiles" YAML section is deprecated and will be removed in 6.0. Use the autowired "Webauthn\Bundle\Service\WebauthnOptionsResponse::forRequest()" helper from a controller of your own; see the "Options Helpers" documentation.';

    private const RP_NAME_DEPRECATION = 'Since web-auth/webauthn-symfony-bundle 5.3.0: The child node "name" at path "webauthn.creation_profiles.default.rp" is deprecated and will be removed in the next major release.';

    #[Test]
    public function aConfigurationThatWritesNoProfileRaisesNoDeprecation(): void
    {
        [, $deprecations] = $this->process([[]]);

        static::assertSame([], $deprecations);
    }

    #[Test]
    public function aConfigurationThatWritesNoProfileStillGetsTheDefaultProfiles(): void
    {
        [$withoutProfiles] = $this->process([[]]);
        [$withNullProfiles] = $this->process([[
            'creation_profiles' => null,
            'request_profiles' => null,
        ]]);

        static::assertSame(['default'], array_keys($withoutProfiles['creation_profiles']));
        static::assertSame(['default'], array_keys($withoutProfiles['request_profiles']));
        static::assertSame($withNullProfiles['creation_profiles'], $withoutProfiles['creation_profiles']);
        static::assertSame($withNullProfiles['request_profiles'], $withoutProfiles['request_profiles']);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function sectionsWrittenByTheApplication(): iterable
    {
        yield 'creation profiles set to null' => [[
            'creation_profiles' => null,
        ], self::CREATION_PROFILES_DEPRECATION];
        yield 'a creation profile' => [[
            'creation_profiles' => [
                'custom' => [],
            ],
        ], self::CREATION_PROFILES_DEPRECATION];
        yield 'request profiles set to null' => [[
            'request_profiles' => null,
        ], self::REQUEST_PROFILES_DEPRECATION];
        yield 'a request profile' => [[
            'request_profiles' => [
                'custom' => [],
            ],
        ], self::REQUEST_PROFILES_DEPRECATION];
        yield 'the rp.name node' => [[
            'creation_profiles' => [
                'default' => [
                    'rp' => [
                        'name' => 'My Application',
                    ],
                ],
            ],
        ], self::RP_NAME_DEPRECATION];
    }

    /**
     * @param array<string, mixed> $configuration
     */
    #[Test]
    #[DataProvider('sectionsWrittenByTheApplication')]
    public function aSectionWrittenByTheApplicationStillRaisesItsDeprecation(
        array $configuration,
        string $deprecation
    ): void {
        [, $deprecations] = $this->process([$configuration]);

        static::assertContains($deprecation, $deprecations);
    }

    #[Test]
    public function aConfigurationSplitInSeveralFilesKeepsTheDefaultProfileNextToItsOwn(): void
    {
        [$configuration, $deprecations] = $this->process([[], [
            'creation_profiles' => [
                'custom' => [],
            ],
        ]]);

        static::assertSame(['default', 'custom'], array_keys($configuration['creation_profiles']));
        static::assertSame([self::CREATION_PROFILES_DEPRECATION], $deprecations);
    }

    /**
     * @param list<array<string, mixed>> $configurations
     *
     * @return array{array<string, mixed>, list<string>}
     */
    private function process(array $configurations): array
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            $deprecations[] = $errstr;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $configuration = (new Processor())->processConfiguration(
                new Configuration('webauthn'),
                $configurations
            );
        } finally {
            restore_error_handler();
        }

        return [$configuration, $deprecations];
    }
}
