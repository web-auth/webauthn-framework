<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Attestation;

use PHPUnit\Framework\Attributes\Test;
use ReflectionProperty;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory;

/**
 * Issue #1064: the creation options factory falls back to the host of the current request only when the bundle
 * hands it the request stack. Every profile of the test configuration sets `rp.id`, so the wiring is checked on the
 * service itself.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1064
 * @internal
 */
final class Issue1064WiringTest extends KernelTestCase
{
    #[Test]
    public function theFactoryReceivesTheRequestStack(): void
    {
        self::bootKernel();

        $factory = self::getContainer()->get(PublicKeyCredentialCreationOptionsFactory::class);
        static::assertInstanceOf(PublicKeyCredentialCreationOptionsFactory::class, $factory);

        static::assertSame(
            self::getContainer()->get('request_stack'),
            (new ReflectionProperty($factory, 'requestStack'))->getValue($factory)
        );
    }
}
