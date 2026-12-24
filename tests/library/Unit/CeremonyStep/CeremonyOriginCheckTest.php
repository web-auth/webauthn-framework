<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\CeremonyStep;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use Webauthn\CeremonyStep\CeremonyStep;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\CheckAllowedOrigins;
use Webauthn\CeremonyStep\CheckOrigin;

/**
 * Without allowed origins, the ceremonies still check the origin with CheckOrigin, which triggers a deprecation for
 * the origins 6.0.0 refuses. With allowed origins, set on the factory or per call, they use CheckAllowedOrigins.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1021
 * @internal
 */
final class CeremonyOriginCheckTest extends TestCase
{
    #[Test]
    public function withoutAllowedOriginsTheCeremoniesFallBackToCheckOrigin(): void
    {
        $factory = new CeremonyStepManagerFactory();

        static::assertInstanceOf(CheckOrigin::class, self::originCheckOf($factory->creationCeremony()));
        static::assertInstanceOf(CheckOrigin::class, self::originCheckOf($factory->conditionalCreateCeremony()));
        static::assertInstanceOf(CheckOrigin::class, self::originCheckOf($factory->requestCeremony()));
    }

    #[Test]
    public function withAllowedOriginsTheCeremoniesUseThem(): void
    {
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins(['https://example.com']);

        static::assertInstanceOf(CheckAllowedOrigins::class, self::originCheckOf($factory->creationCeremony()));
        static::assertInstanceOf(CheckAllowedOrigins::class, self::originCheckOf($factory->requestCeremony()));
    }

    #[Test]
    public function allowedOriginsPassedPerCallAreUsed(): void
    {
        $factory = new CeremonyStepManagerFactory();

        static::assertInstanceOf(
            CheckAllowedOrigins::class,
            self::originCheckOf($factory->requestCeremony(['https://example.com']))
        );
    }

    private static function originCheckOf(CeremonyStepManager $ceremonyStepManager): CeremonyStep
    {
        /** @var list<CeremonyStep> $steps */
        $steps = (new ReflectionProperty(CeremonyStepManager::class, 'steps'))->getValue($ceremonyStepManager);
        foreach ($steps as $step) {
            if ($step instanceof CheckOrigin || $step instanceof CheckAllowedOrigins) {
                return $step;
            }
        }
        static::fail('The ceremony has no origin check.');
    }
}
