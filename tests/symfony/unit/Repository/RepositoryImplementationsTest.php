<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Repository;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use ReflectionMethod;
use ReflectionNamedType;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\DummyCredentialRecordRepository;
use Webauthn\Bundle\Repository\DummyPublicKeyCredentialSourceRepository;
use Webauthn\CredentialRecord;

/**
 * Tests for bundle repository implementations.
 *
 * @internal
 */
final class RepositoryImplementationsTest extends TestCase
{
    #[Test]
    public function dummyCredentialRecordRepositoryImplementsNewInterface(): void
    {
        $repository = new DummyCredentialRecordRepository(new NullLogger());

        static::assertInstanceOf(CredentialRecordRepositoryInterface::class, $repository);
    }

    #[Test]
    public function dummyPublicKeyCredentialSourceRepositoryImplementsNewInterface(): void
    {
        $repository = new DummyPublicKeyCredentialSourceRepository(new NullLogger());

        static::assertInstanceOf(CredentialRecordRepositoryInterface::class, $repository);
    }

    #[Test]
    public function newSaverInterfaceUsesNewMethodName(): void
    {
        $reflection = new ReflectionMethod(CanSaveCredentialRecord::class, 'saveCredentialRecord');
        $parameters = $reflection->getParameters();

        static::assertCount(1, $parameters);
        $paramType = $parameters[0]->getType();

        static::assertInstanceOf(ReflectionNamedType::class, $paramType);
        static::assertSame(CredentialRecord::class, $paramType->getName());
    }
}
