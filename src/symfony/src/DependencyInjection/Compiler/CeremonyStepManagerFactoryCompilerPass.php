<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection\Compiler;

use function array_filter;
use function array_values;
use function count;
use function is_array;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AuthenticationExtensions\ExtensionOutputCheckerHandler;
use Webauthn\Bundle\CacheWarmer\RelatedOriginsLabelLimitWarmer;
use Webauthn\Bundle\Controller\AllowedOriginsController;
use Webauthn\Bundle\Routing\Loader;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\ClientDataCollector\ClientDataCollectorManager;
use Webauthn\MetadataService\CertificateChain\CertificateChainValidator;
use Webauthn\MetadataService\MetadataStatementRepository;
use Webauthn\MetadataService\StatusReportRepository;
use Webauthn\Util\PublicSuffixResolver;

final class CeremonyStepManagerFactoryCompilerPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (! $container->hasDefinition(CeremonyStepManagerFactory::class)) {
            return;
        }
        $definition = $container->getDefinition(CeremonyStepManagerFactory::class);
        $this->setAttestationStatementSupportManager($container, $definition);
        $this->setExtensionOutputCheckerHandler($container, $definition);
        $this->setClientDataCollectorManager($container, $definition);
        $this->enableMetadataStatementSupport($container, $definition);
        $this->enableCertificateChainValidator($container, $definition);
        $this->setEnterpriseAttestationTrustAnchors($container, $definition);
        $this->setAlgorithmManager($container, $definition);
        $this->enableTopOriginValidator($container, $definition);
        $this->setSecuredRelyingPartyId($container, $definition);
        $this->setAllowedOrigins($container, $definition);
        $this->registerRelatedOriginsEndpoint($container);
    }

    private function setAttestationStatementSupportManager(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition(AttestationStatementSupportManager::class)) {
            return;
        }

        $definition->addMethodCall(
            'setAttestationStatementSupportManager',
            [new Reference(AttestationStatementSupportManager::class)]
        );
    }

    private function setExtensionOutputCheckerHandler(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition(ExtensionOutputCheckerHandler::class)) {
            return;
        }

        $definition->addMethodCall(
            'setExtensionOutputCheckerHandler',
            [new Reference(ExtensionOutputCheckerHandler::class)]
        );
    }

    private function setClientDataCollectorManager(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition(ClientDataCollectorManager::class)) {
            return;
        }

        $definition->addMethodCall(
            'setClientDataCollectorManager',
            [new Reference(ClientDataCollectorManager::class)]
        );
    }

    private function enableMetadataStatementSupport(ContainerBuilder $container, Definition $definition): void
    {
        if (
            ! $container->hasAlias(MetadataStatementRepository::class) ||
            ! $container->hasAlias(StatusReportRepository::class) ||
            ! $container->hasAlias(CertificateChainValidator::class)
        ) {
            return;
        }

        $definition->addMethodCall('enableMetadataStatementSupport', [
            new Reference(MetadataStatementRepository::class),
            new Reference(StatusReportRepository::class),
            new Reference(CertificateChainValidator::class),
            $container->hasParameter('webauthn.metadata.require_statement')
                ? '%webauthn.metadata.require_statement%'
                : true,
        ]);
    }

    private function enableCertificateChainValidator(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition(CertificateChainValidator::class)) {
            return;
        }

        $definition->addMethodCall('enableCertificateChainValidator', [
            new Reference(CertificateChainValidator::class),
        ]);
    }

    private function setEnterpriseAttestationTrustAnchors(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasParameter('webauthn.metadata.enterprise_attestation_trust_anchors')) {
            return;
        }
        $trustAnchors = $container->getParameter('webauthn.metadata.enterprise_attestation_trust_anchors');
        if ($trustAnchors === []) {
            return;
        }

        $definition->addMethodCall('setEnterpriseAttestationTrustAnchors', [$trustAnchors]);
    }

    private function enableTopOriginValidator(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition(TopOriginValidator::class) && ! $container->hasAlias(
            TopOriginValidator::class
        )) {
            return;
        }

        $definition->addMethodCall('enableTopOriginValidator', [new Reference(TopOriginValidator::class)]);
    }

    private function setAlgorithmManager(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasDefinition('webauthn.cose.algorithm.manager')) {
            return;
        }

        $definition->addMethodCall('setAlgorithmManager', [new Reference('webauthn.cose.algorithm.manager')]);
    }

    /**
     * @deprecated Will be removed in 6.0.0
     */
    private function setSecuredRelyingPartyId(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasParameter('webauthn.secured_relying_party_ids')) {
            return;
        }

        $definition->addMethodCall('setSecuredRelyingPartyId', [
            $container->getParameter('webauthn.secured_relying_party_ids'),
        ]);
    }

    private function setAllowedOrigins(ContainerBuilder $container, Definition $definition): void
    {
        if (! $container->hasParameter('webauthn.allowed_origins') || $container->getParameter(
            'webauthn.allow_subdomains'
        ) === null) {
            return;
        }
        $allowedOrigins = $container->getParameter('webauthn.allowed_origins');
        if (! is_array($allowedOrigins) || count($allowedOrigins) === 0) {
            return;
        }

        $definition->addMethodCall('setAllowedOrigins', [
            $container->getParameter('webauthn.allowed_origins'),
            $container->getParameter('webauthn.allow_subdomains'),
        ]);
    }

    /**
     * The "/.well-known/webauthn" endpoint publishes "webauthn.related_origins.origins", independent from the origins
     * the verifiers accept. When that list is empty, it publishes the deprecated "webauthn.allowed_origins", as it did
     * before the list existed. Without any origin to publish, the endpoint is not served.
     */
    private function registerRelatedOriginsEndpoint(ContainerBuilder $container): void
    {
        if (! $container->hasDefinition(Loader::class)) {
            return;
        }
        $relatedOrigins = $this->getRelatedOrigins($container);
        if (count($relatedOrigins) === 0) {
            return;
        }

        $controllerDefinition = $container->setDefinition(
            AllowedOriginsController::class,
            new Definition(AllowedOriginsController::class, [$relatedOrigins])
        );
        $controllerDefinition->setPublic(true);
        $definition = $container->getDefinition(Loader::class);
        $definition->addMethodCall('add', ['/.well-known/webauthn', null, AllowedOriginsController::class, 'GET']);
        $this->registerRelatedOriginsLabelLimitWarmer($container, $relatedOrigins);
    }

    /**
     * @return array<mixed>
     */
    private function getRelatedOrigins(ContainerBuilder $container): array
    {
        $relatedOrigins = $container->hasParameter('webauthn.related_origins.origins')
            ? $container->getParameter('webauthn.related_origins.origins')
            : [];
        if (is_array($relatedOrigins) && count($relatedOrigins) !== 0) {
            return $relatedOrigins;
        }
        $allowedOrigins = $container->hasParameter('webauthn.allowed_origins')
            ? $container->getParameter('webauthn.allowed_origins')
            : [];

        return is_array($allowedOrigins) ? $allowedOrigins : [];
    }

    /**
     * The label limit is a client-side anti-tracking mitigation, so the warning is only worth emitting when the
     * "/.well-known/webauthn" endpoint is actually published. Deriving an eTLD+1 label needs a public suffix list,
     * which the library does not ship: the check is therefore skipped unless the application registered a
     * {@see PublicSuffixResolver}.
     *
     * @param array<mixed> $allowedOrigins
     *
     * @see https://www.w3.org/TR/webauthn-3/#sctn-related-origins
     */
    private function registerRelatedOriginsLabelLimitWarmer(ContainerBuilder $container, array $allowedOrigins): void
    {
        if (! $container->hasParameter('webauthn.related_origins.label_limit_check')
            || $container->getParameter('webauthn.related_origins.label_limit_check') !== true) {
            return;
        }
        if (! $container->hasAlias(PublicSuffixResolver::class) && ! $container->hasDefinition(
            PublicSuffixResolver::class
        )) {
            return;
        }

        $definition = new Definition(RelatedOriginsLabelLimitWarmer::class, [
            array_values(array_filter($allowedOrigins, is_string(...))),
            new Reference(PublicSuffixResolver::class),
            new Reference('webauthn.logger'),
        ]);
        $definition->addTag('kernel.cache_warmer');
        $container->setDefinition(RelatedOriginsLabelLimitWarmer::class, $definition);
    }
}
