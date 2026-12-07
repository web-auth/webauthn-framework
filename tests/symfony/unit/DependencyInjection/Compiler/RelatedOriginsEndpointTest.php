<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DependencyInjection\Compiler;

use Matthias\SymfonyDependencyInjectionTest\PhpUnit\AbstractExtensionTestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\DependencyInjection\Definition;
use Webauthn\Bundle\CacheWarmer\RelatedOriginsLabelLimitWarmer;
use Webauthn\Bundle\Controller\AllowedOriginsController;
use Webauthn\Bundle\DependencyInjection\Compiler\CeremonyStepManagerFactoryCompilerPass;
use Webauthn\Bundle\DependencyInjection\WebauthnExtension;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Util\PdpPublicSuffixResolver;

/**
 * The "/.well-known/webauthn" endpoint of Related Origin Requests publishes "webauthn.related_origins.origins" only, a
 * list independent from the origins the verifiers accept. Unlike 5.x, it never publishes "webauthn.allowed_origins".
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1020
 * @see https://www.w3.org/TR/webauthn-3/#sctn-related-origins
 * @internal
 */
final class RelatedOriginsEndpointTest extends AbstractExtensionTestCase
{
    #[Test]
    public function theListIsEmptyByDefault(): void
    {
        $this->load();

        $this->assertContainerBuilderHasParameter('webauthn.related_origins.origins', []);
        $this->processCompilerPass();
        static::assertFalse($this->container->hasDefinition(AllowedOriginsController::class));
    }

    #[Test]
    public function theEndpointPublishesTheRelatedOrigins(): void
    {
        $this->load([
            'related_origins' => [
                'origins' => ['https://example.com', 'https://example.co.uk'],
            ],
        ]);
        $this->processCompilerPass();

        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            AllowedOriginsController::class,
            0,
            ['https://example.com', 'https://example.co.uk']
        );
    }

    #[Test]
    public function theRelatedOriginsAreNotAcceptedByTheVerifiers(): void
    {
        $this->load([
            'related_origins' => [
                'origins' => ['https://example.com', 'https://example.co.uk'],
            ],
        ]);
        $this->processCompilerPass();

        static::assertFalse(
            $this->container->getDefinition(CeremonyStepManagerFactory::class)
                ->hasMethodCall('setAllowedOrigins')
        );
    }

    #[Test]
    public function theRelatedOriginsTakePrecedenceOverTheAllowedOrigins(): void
    {
        $this->load([
            'allowed_origins' => ['https://login.example.com'],
            'related_origins' => [
                'origins' => ['https://example.com', 'https://example.co.uk'],
            ],
        ]);
        $this->processCompilerPass();

        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            AllowedOriginsController::class,
            0,
            ['https://example.com', 'https://example.co.uk']
        );
        $this->assertContainerBuilderHasServiceDefinitionWithMethodCall(
            CeremonyStepManagerFactory::class,
            'setAllowedOrigins',
            [['https://login.example.com'], false]
        );
    }

    #[Test]
    public function theAllowedOriginsAreNotPublished(): void
    {
        $this->load([
            'allowed_origins' => ['https://login.example.com', 'https://example.co.uk'],
            'related_origins' => [
                'public_suffix_resolver' => 'app.public_suffix_resolver',
            ],
        ]);
        $this->setDefinition('app.public_suffix_resolver', new Definition(PdpPublicSuffixResolver::class));
        $this->processCompilerPass();

        static::assertFalse($this->container->hasDefinition(AllowedOriginsController::class));
        static::assertFalse($this->container->hasDefinition(RelatedOriginsLabelLimitWarmer::class));
    }

    #[Test]
    public function theLabelLimitIsCheckedOnTheRelatedOrigins(): void
    {
        $this->load([
            'allowed_origins' => ['https://login.example.com'],
            'related_origins' => [
                'origins' => ['https://example.com', 'https://example.co.uk'],
                'public_suffix_resolver' => 'app.public_suffix_resolver',
            ],
        ]);
        $this->setDefinition('app.public_suffix_resolver', new Definition(PdpPublicSuffixResolver::class));
        $this->processCompilerPass();

        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            RelatedOriginsLabelLimitWarmer::class,
            0,
            ['https://example.com', 'https://example.co.uk']
        );
    }

    protected function getContainerExtensions(): array
    {
        return [new WebauthnExtension('webauthn')];
    }

    private function processCompilerPass(): void
    {
        (new CeremonyStepManagerFactoryCompilerPass())->process($this->container);
    }
}
