<?php

declare(strict_types=1);

namespace Webauthn\Stimulus;

use function dirname;
use function is_array;
use function is_string;
use Symfony\Component\AssetMapper\AssetMapperBundle;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use function trigger_deprecation;

/**
 * @deprecated since 5.3.0, the Stimulus controllers are published on npm as "@web-auth/webauthn-stimulus". This bundle
 *             and its Composer package are removed in 6.0.0.
 */
final class WebauthnStimulusBundle extends AbstractBundle
{
    /**
     * The README and the documentation announced the deprecation since 5.3.0; an application that registers the
     * bundle now raises the notice when its container is built.
     */
    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        trigger_deprecation(
            'web-auth/webauthn-stimulus',
            '5.3.0',
            'The "%s" bundle of the "web-auth/webauthn-stimulus" Composer package is deprecated and will be removed in 6.0.0. Remove the bundle and the package, and install the npm package "@web-auth/webauthn-stimulus"; see the "Symfony UX" documentation.',
            self::class
        );
    }

    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        if (! $this->isAssetMapperAvailable($builder)) {
            return;
        }

        // Registers assets/src as an AssetMapper path under the @web-auth/webauthn-stimulus
        // namespace so the `path:%PACKAGE%/...` entries published in package.json resolve
        // through ImportMapManager::findAsset(). Without this, importmap:require fails with
        // "The path ... cannot be found" when the recipe processes the package on install
        // (issue #842).
        $builder->prependExtensionConfig('framework', [
            'asset_mapper' => [
                'paths' => [
                    dirname(__DIR__) . '/assets/src' => '@web-auth/webauthn-stimulus',
                ],
            ],
        ]);
    }

    /**
     * Up to Symfony 8.1, FrameworkBundle ships the AssetMapper configuration itself, in the file probed below. Since
     * Symfony 8.2, it comes from the AssetMapperBundle of the component, which FrameworkBundle registers on its own
     * and exposes under the same "framework.asset_mapper" key.
     */
    private function isAssetMapperAvailable(ContainerBuilder $container): bool
    {
        if (! interface_exists(AssetMapperInterface::class)) {
            return false;
        }

        $bundlesMetadata = $container->getParameter('kernel.bundles_metadata');
        if (! is_array($bundlesMetadata)) {
            return false;
        }

        $frameworkBundle = $bundlesMetadata['FrameworkBundle'] ?? null;
        if (! is_array($frameworkBundle)) {
            return false;
        }

        $frameworkBundlePath = $frameworkBundle['path'] ?? null;
        if (! is_string($frameworkBundlePath)) {
            return false;
        }

        return is_file($frameworkBundlePath . '/Resources/config/asset_mapper.php')
            || class_exists(AssetMapperBundle::class);
    }
}
