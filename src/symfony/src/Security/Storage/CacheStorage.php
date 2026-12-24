<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Storage;

use Psr\Cache\CacheItemPoolInterface;
use RuntimeException;
use function sprintf;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

final readonly class CacheStorage implements SpcOptionsStorage
{
    private const CACHE_PARAMETER = 'WEBAUTHN_PUBLIC_KEY_OPTIONS';

    public function __construct(
        private CacheItemPoolInterface $cache
    ) {
    }

    public function store(Item $item): void
    {
        $key = sprintf(
            '%s-%s',
            self::CACHE_PARAMETER,
            hash('xxh128', $item->getPublicKeyCredentialOptions()->challenge)
        );

        $cacheItem = $this->cache->getItem($key);
        $cacheItem->set($item);
        $saved = $this->cache->save($cacheItem);
        ($saved || $item->getSpcContext() === null) || throw new RuntimeException('Unable to store SPC options.');
    }

    /**
     * The item is deleted once read. For an SPC item, a failed deletion is refused, so the options cannot be redeemed
     * again after a cache error. PSR-6 has no atomic read-and-delete, though: two requests carrying the same challenge
     * at the same time can both read the item before either deletes it, and `deleteItem()` reports success for a key
     * already gone. This is not a single-use claim: as SpcOptionsStorage says, the relying party claims its pending
     * operation atomically before acting on the verified payment.
     */
    public function get(string $challenge): Item
    {
        $key = sprintf('%s-%s', self::CACHE_PARAMETER, hash('xxh128', $challenge));
        $cacheItem = $this->cache->getItem($key);
        if (! $cacheItem->isHit()) {
            throw new BadRequestHttpException('No public key credential options available.');
        }
        $item = $cacheItem->get();
        $deleted = $this->cache->deleteItem($key);
        if (! $item instanceof Item) {
            throw new BadRequestHttpException('No public key credential options available.');
        }
        ($deleted || $item->getSpcContext() === null) || throw new BadRequestHttpException('Unable to consume SPC options.');

        return $item;
    }
}
