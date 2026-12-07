<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\CeremonyStep;

use function class_exists;
use function method_exists;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use Webauthn\CeremonyStep\CeremonyStep;
use Webauthn\CeremonyStep\CeremonyStepManager;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\CheckAllowedOrigins;
use Webauthn\CeremonyStep\CheckSameOrigin;

/**
 * Without allowed origins, the ceremonies only accept an HTTPS origin on the host of the request (CheckSameOrigin).
 * With allowed origins, set on the factory or per call, they use CheckAllowedOrigins. CheckOrigin, which accepted the
 * Relying Party ID and all its subdomains, and the secured Relying Party IDs are removed.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1021
 * @internal
 */
final class CeremonyOriginCheckTest extends TestCase
{
    #[Test]
    public function withoutAllowedOriginsTheCeremoniesOnlyAcceptTheOriginOfTheRequest(): void
    {
        $factory = new CeremonyStepManagerFactory();

        static::assertInstanceOf(CheckSameOrigin::class, self::originCheckOf($factory->creationCeremony()));
        static::assertInstanceOf(CheckSameOrigin::class, self::originCheckOf($factory->conditionalCreateCeremony()));
        static::assertInstanceOf(CheckSameOrigin::class, self::originCheckOf($factory->requestCeremony()));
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

    #[Test]
    public function theRelyingPartyIdCheckAndTheSecuredRelyingPartyIdsAreRemoved(): void
    {
        static::assertFalse(class_exists('Webauthn\CeremonyStep\CheckOrigin'));
        static::assertFalse(method_exists(CeremonyStepManagerFactory::class, 'setSecuredRelyingPartyId'));
    }

    private static function originCheckOf(CeremonyStepManager $ceremonyStepManager): CeremonyStep
    {
        /** @var list<CeremonyStep> $steps */
        $steps = (new ReflectionProperty(CeremonyStepManager::class, 'steps'))->getValue($ceremonyStepManager);
        foreach ($steps as $step) {
            if ($step instanceof CheckSameOrigin || $step instanceof CheckAllowedOrigins) {
                return $step;
            }
        }
        static::fail('The ceremony has no origin check.');
    }
}
