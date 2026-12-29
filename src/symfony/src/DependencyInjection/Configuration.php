<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection;

use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Webauthn\Bundle\Repository\DummyPublicKeyCredentialSourceRepository;
use Webauthn\Bundle\Repository\DummyPublicKeyCredentialUserEntityRepository;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\Counter\ThrowExceptionIfInvalid;
use Webauthn\MetadataService\CertificateChain\PhpCertificateChainValidator;
use Webauthn\SimpleFakeCredentialGenerator;

final readonly class Configuration implements ConfigurationInterface
{
    public function __construct(
        private string $alias
    ) {
    }

    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder($this->alias);
        /** @var ArrayNodeDefinition $rootNode */
        $rootNode = $treeBuilder->getRootNode();

        $rootNode->addDefaultsIfNotSet();

        $rootNode->children()
            ->scalarNode('fake_credential_generator')
            ->defaultValue(SimpleFakeCredentialGenerator::class)
            ->cannotBeEmpty()
            ->info(
                'A service that implements the FakeCredentialGenerator to generate fake credentials for preventing username enumeration.'
            )
            ->end()
            ->scalarNode('clock')
            ->defaultValue('webauthn.clock.default')
            ->info('PSR-20 Clock service.')
            ->end()
            ->scalarNode('options_storage')
            ->defaultValue(SessionStorage::class)
            ->info('Service responsible of the options/user entity storage during the ceremony')
            ->end()
            ->scalarNode('event_dispatcher')
            ->defaultValue(EventDispatcherInterface::class)
            ->info('PSR-14 Event Dispatcher service.')
            ->end()
            ->scalarNode('http_client')
            ->cannotBeEmpty()
            ->defaultValue('webauthn.http_client.default')
            ->info('A Symfony HTTP client.')
            ->end()
            ->scalarNode('logger')
            ->defaultValue('webauthn.logger.default')
            ->info('A PSR-3 logger to receive logs during the processes')
            ->end()
            ->scalarNode('credential_repository')
            ->cannotBeEmpty()
            ->defaultValue(DummyPublicKeyCredentialSourceRepository::class)
            ->info('This repository is responsible of the credential storage')
            ->end()
            ->scalarNode('user_repository')
            ->cannotBeEmpty()
            ->defaultValue(DummyPublicKeyCredentialUserEntityRepository::class)
            ->info('This repository is responsible of the user storage')
            ->end()
            ->booleanNode('ceremony_origin_pinning')
            ->info(
                'For ordinary WebAuthn, require the response origin to match the origin of the HTTP options request in addition to the allow list.'
                . ' The verifier helpers use this setting as their default. Override it on a verifier with withCeremonyOriginPinning().'
                . ' When enabled, stored ceremonies without an origin are rejected. Keep it disabled for native app facets (android:apk-key-hash:...) and ordinary flows whose options request and ceremony use different origins.'
                . ' SPC verification checks the caller origin, framing and top origin from the issued SpcContext. The options endpoint may use a different HTTP origin.'
                . ' See https://github.com/w3c/webauthn/issues/2466'
            )
            ->defaultFalse()
            ->end()
            ->arrayNode('related_origins')
            ->addDefaultsIfNotSet()
            ->info('Related Origin Requests (WebAuthn Level 3) settings, applied to the "/.well-known/webauthn" endpoint.')
            ->children()
            ->arrayNode('origins')
            ->info(
                'Origins published on the "/.well-known/webauthn" endpoint, which is only served when this list is not empty. The list is independent from the origins the verifiers accept.'
            )
            ->scalarPrototype()
            ->cannotBeEmpty()
            ->end()
            ->end()
            ->scalarNode('public_suffix_resolver')
            ->defaultNull()
            ->info(
                'Service implementing Webauthn\\Util\\PublicSuffixResolver, used to derive the eTLD+1 label of the published origins. Without it the label limit cannot be checked. "Webauthn\\Util\\PdpPublicSuffixResolver" adapts "jeremykendall/php-domain-parser".'
            )
            ->end()
            ->booleanNode('label_limit_check')
            ->defaultTrue()
            ->info(
                'Warns when the published origins resolve to more than 5 distinct eTLD+1 labels: clients silently ignore the extra ones. Set to false to opt out of the check.'
            )
            ->end()
            ->end()
            ->end()
            ->scalarNode('counter_checker')
            ->defaultValue(ThrowExceptionIfInvalid::class)
            ->cannotBeEmpty()
            ->info(
                'This service will check if the counter is valid. By default it throws an exception (recommended).'
            )
            ->end()
            ->scalarNode('top_origin_validator')
            ->defaultNull()
            ->info('For cross origin (e.g. iframe), this service will be in charge of verifying the top origin.')
            ->end()
            ->end();

        $this->addMetadataConfig($rootNode);
        $this->addPasskeyEndpointsConfig($rootNode);

        return $treeBuilder;
    }

    private function addMetadataConfig(ArrayNodeDefinition $rootNode): void
    {
        $rootNode->children()
            ->arrayNode('metadata')
            ->canBeEnabled()
            ->info('Enable the support of the Metadata Statements. Please read the documentation for this feature.')
            ->children()
            ->scalarNode('mds_repository')
            ->isRequired()
            ->info('The Metadata Statement repository.')
            ->end()
            ->scalarNode('status_report_repository')
            ->isRequired()
            ->info('The Status Report repository.')
            ->end()
            ->scalarNode('certificate_chain_checker')
            ->cannotBeEmpty()
            ->defaultValue(PhpCertificateChainValidator::class)
            ->info('A Certificate Chain checker.')
            ->end()
            ->booleanNode('require_statement')
            ->defaultTrue()
            ->info(
                'Refuse a full attestation (basic, AttCA or AnonCA) whose AAGUID, the null AAGUID included, has no Metadata Statement. When false, such an attestation is accepted without its certificate chain being verified, and the "Webauthn\\Event\\AttestationCheckedAgainstMetadata" event tells whether the authenticator model was verified or only declared. The status reports of the AAGUID still apply.'
            )
            ->end()
            ->arrayNode('enterprise_attestation_trust_anchors')
            ->scalarPrototype()
            ->cannotBeEmpty()
            ->end()
            ->info(
                'Trust anchors of the enterprise attestations, as PEM or Base64-encoded DER certificates. When the creation options ask for the "enterprise" attestation conveyance preference, a full attestation must chain up to one of them, whether its AAGUID has a Metadata Statement or not: the root certificates of the Metadata Statements do not count. The status reports of the AAGUID still apply.'
            )
            ->end()
            ->end()
            ->end()
            ->end();
    }

    private function addPasskeyEndpointsConfig(ArrayNodeDefinition $rootNode): void
    {
        $rootNode->children()
            ->arrayNode('passkey_endpoints')
            ->canBeEnabled()
            ->info(
                'Enable the .well-known/passkey-endpoints discovery endpoint as defined in the W3C Passkey Endpoints specification.'
            )
            ->children()
            ->append($this->getUrlNode('enroll', 'URL to the passkey enrollment/creation interface.'))
            ->append($this->getUrlNode('manage', 'URL to the passkey management interface.'))
            ->append(
                $this->getUrlNode(
                    'prf_usage_details',
                    'URL to informational page about PRF (Pseudo-Random Function) extension usage.'
                )
            )
            ->end()
            ->end()
            ->end();
    }

    private function getUrlNode(string $name, string $info): ArrayNodeDefinition
    {
        $treeBuilder = new TreeBuilder($name);
        $node = $treeBuilder->getRootNode();
        $node
            ->info($info)
            ->beforeNormalization()
            ->ifString()
            ->then(static fn (string $v): array => [
                'path' => $v,
            ])
            ->end()
            ->children()
            ->scalarNode('path')
            ->isRequired()
            ->info('The absolute HTTPS URL or Symfony route name.')
            ->example(['https://example.com/enroll', 'app_passkey_enroll'])
            ->end()
            ->arrayNode('params')
            ->treatFalseLike([])
            ->treatTrueLike([])
            ->treatNullLike([])
            ->prototype('variable')
            ->end()
            ->info('Route parameters (only used when path is a Symfony route name).')
            ->end()
            ->end()
            ->end();

        return $node;
    }
}
