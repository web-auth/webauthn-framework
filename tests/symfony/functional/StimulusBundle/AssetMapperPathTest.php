<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\StimulusBundle;

use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\AssetMapper\AssetMapperInterface;

/**
 * Issue #842, seen from a booted kernel: the assets of the bundle have to be known to AssetMapper, whichever bundle
 * provides its configuration. FrameworkBundle did up to Symfony 8.1, the AssetMapperBundle of the component does
 * since Symfony 8.2.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/842
 * @internal
 */
final class AssetMapperPathTest extends KernelTestCase
{
    #[Test]
    public function theAssetsOfTheBundleAreMapped(): void
    {
        static::bootKernel();
        $assetMapper = static::getContainer()->get('asset_mapper');
        static::assertInstanceOf(AssetMapperInterface::class, $assetMapper);

        $asset = $assetMapper->getAsset('@web-auth/webauthn-stimulus/index.js');

        static::assertNotNull($asset, 'The assets of the bundle are not mapped.');
        static::assertSame(
            realpath(__DIR__ . '/../../../../src/stimulus/assets/src/index.js'),
            realpath($asset->sourcePath)
        );
    }
}
