<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Storage;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemPoolInterface;
use RuntimeException;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Webauthn\Bundle\Security\Storage\CacheStorage;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * @internal
 */
final class CacheStorageTest extends TestCase
{
    #[Test]
    public function roundTripsAndConsumesMarkedOptionsThroughTheSerializedCache(): void
    {
        $fixture = new SpcCeremonyFixture("passkey\0\xff", "user\0\xff");
        $context = SpcCeremonyFixture::context();
        $options = $fixture->registrationOptions('conditional', excluded: [$fixture->record()->getPublicKeyCredentialDescriptor()]);
        $store = new CacheStorage(new ArrayAdapter());
        $store->store(Item::create($options, $options->user, 'https://issuer.example.test')->withScope('spc-enrollment')->withSpc($context));

        $item = $store->get($options->challenge);
        static::assertEquals($context, $item->getSpcContext());
        static::assertEquals($options, $item->getPublicKeyCredentialOptions());
        static::assertNotSame($options, $item->getPublicKeyCredentialOptions());
        static::assertSame($fixture->handle, $item->getPublicKeyCredentialUserEntity()?->id);
        static::assertSame('https://issuer.example.test', $item->getCeremonyOrigin());
        static::assertSame('spc-enrollment', $item->getScope());
        $this->expectException(BadRequestHttpException::class);
        $store->get($options->challenge);
    }

    #[Test]
    public function doesNotIssueAChallengeWhenTheCacheReportsAFailedWrite(): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        $cache = $this->createMock(CacheItemPoolInterface::class);
        $cache->expects(static::once())->method('getItem')->willReturn((new ArrayAdapter())->getItem('item'));
        $cache->expects(static::once())->method('save')->willReturn(false);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Unable to store SPC options.');
        (new CacheStorage($cache))->store(Item::create($fixture->paymentOptions($context), null)->withSpc($context));
    }

    #[Test]
    public function doesNotReturnAnSpcItemWhenTheCacheReportsAFailedRemoval(): void
    {
        $fixture = new SpcCeremonyFixture();
        $context = SpcCeremonyFixture::context();
        $options = $fixture->paymentOptions($context);
        $record = Item::create($options, null)->withScope('spc-payment')->withSpc($context);
        $pool = new ArrayAdapter();
        $pool->save($pool->getItem('item')->set($record));
        $cache = $this->createMock(CacheItemPoolInterface::class);
        $cache->expects(static::once())->method('getItem')->willReturn($pool->getItem('item'));
        $cache->expects(static::once())->method('deleteItem')->willReturn(false);

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('Unable to consume SPC options.');
        (new CacheStorage($cache))->get($options->challenge);
    }
}
