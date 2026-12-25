<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Configuration;

use PHPUnit\Framework\Attributes\Test;
use ReflectionObject;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CeremonyStep\CheckAllowedOrigins;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * Regression test that pins the per-controller origin override behaviour for
 * `controllers.creation[].allowed_origins` / `allow_subdomains` on both `creation` and `request` controllers.
 *
 * The bundle once accepted these fields in the YAML schema but dropped them at runtime. This test boots the actual
 * test kernel and inspects the per-controller `CheckAllowedOrigins` step to confirm that the per-controller
 * `allowed_origins` list and `allow_subdomains` are honoured. Each controller of the test kernel has a single
 * distinctive origin (`https://creation-test.example`, `https://request-test.example`).
 *
 * @internal
 */
final class ControllersConfigOriginOverrideTest extends WebauthnTestCase
{
    #[Test]
    public function creationControllerHonoursItsOwnAllowedOriginsAndAllowSubdomains(): void
    {
        self::bootKernel();

        $csm = static::getContainer()
            ->get('webauthn.controller.creation.response.ceremony_step_manager.test');
        static::assertInstanceOf(CeremonyStepManager::class, $csm);

        $check = $this->extractCheckAllowedOrigins($csm);

        static::assertSame(
            ['https://creation-test.example'],
            $this->reflectProperty($check, 'fullOrigins'),
            'Per-controller `controllers.creation[].allowed_origins` MUST be honoured.'
        );
        static::assertTrue(
            $this->reflectProperty($check, 'allowSubdomains'),
            'Per-controller `controllers.creation[].allow_subdomains` MUST be honoured.'
        );
    }

    #[Test]
    public function requestControllerHonoursItsOwnAllowedOriginsAndAllowSubdomains(): void
    {
        self::bootKernel();

        $csm = static::getContainer()
            ->get('webauthn.controller.request.response.ceremony_step_manager.test');
        static::assertInstanceOf(CeremonyStepManager::class, $csm);

        $check = $this->extractCheckAllowedOrigins($csm);

        static::assertSame(
            ['https://request-test.example'],
            $this->reflectProperty($check, 'fullOrigins'),
            'Per-controller `controllers.request[].allowed_origins` MUST be honoured.'
        );
        static::assertFalse(
            $this->reflectProperty($check, 'allowSubdomains'),
            'Per-controller `controllers.request[].allow_subdomains` MUST be honoured.'
        );
    }

    private function extractCheckAllowedOrigins(CeremonyStepManager $csm): CheckAllowedOrigins
    {
        $steps = $this->reflectProperty($csm, 'steps');
        static::assertIsArray($steps);

        foreach ($steps as $step) {
            if ($step instanceof CheckAllowedOrigins) {
                return $step;
            }
        }

        static::fail('Expected a CheckAllowedOrigins step in the ceremony step manager.');
    }

    private function reflectProperty(object $target, string $name): mixed
    {
        return (new ReflectionObject($target))
            ->getProperty($name)
            ->getValue($target);
    }
}
