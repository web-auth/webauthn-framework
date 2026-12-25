<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection;

use function array_key_exists;
use function class_exists;
use Cose\Algorithm\Algorithm;
use Doctrine\ORM\Event\LoadClassMetadataEventArgs;
use function is_array;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Config\Loader\FileLoader;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Webauthn\AttestationStatement\AttestationStatementSupport;
use Webauthn\AuthenticationExtensions\ExtensionOutputChecker;
use Webauthn\Bundle\DependencyInjection\Compiler\AttestationStatementSupportCompilerPass;
use Webauthn\Bundle\DependencyInjection\Compiler\CoseAlgorithmCompilerPass;
use Webauthn\Bundle\DependencyInjection\Compiler\EventDispatcherSetterCompilerPass;
use Webauthn\Bundle\DependencyInjection\Compiler\ExtensionOutputCheckerCompilerPass;
use Webauthn\Bundle\DependencyInjection\Compiler\LoggerSetterCompilerPass;
use Webauthn\Bundle\Doctrine\Type as DbalType;
use Webauthn\Bundle\Doctrine\UnmappedEntityListener;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\Counter\CounterChecker;
use Webauthn\Event\CanDispatchEvents;
use Webauthn\FakeCredentialGenerator;
use Webauthn\MetadataService\CanLogData;
use Webauthn\MetadataService\CertificateChain\CertificateChainValidator;
use Webauthn\MetadataService\MetadataStatementRepository;
use Webauthn\MetadataService\StatusReportRepository;
use Webauthn\Util\PublicSuffixResolver;

final class WebauthnExtension extends Extension implements PrependExtensionInterface
{
    public function __construct(
        private readonly string $alias
    ) {
    }

    public function getAlias(): string
    {
        return $this->alias;
    }

    public function load(array $configs, ContainerBuilder $container): void
    {
        $processor = new Processor();
        /** @var array{options_storage: string, ceremony_origin_pinning: bool, related_origins: array{origins: array<string>, public_suffix_resolver: string|null, label_limit_check: bool}, event_dispatcher: string, clock: string, top_origin_validator: string|null, http_client: string, logger: string, fake_credential_generator: string, credential_repository: string, user_repository: string, counter_checker: string, metadata: array{enabled: bool, mds_repository: string, status_report_repository: string, certificate_chain_checker: string, require_statement: bool, enterprise_attestation_trust_anchors: array<string>}, creation_profiles: array<string, mixed>, request_profiles: array<string, mixed>, client_override_policy: array<string, mixed>, passkey_endpoints: array{enabled: bool, enroll: string|array<string, mixed>|null, manage: string|array<string, mixed>|null, prf_usage_details: string|array<string, mixed>|null}} $config */
        $config = $processor->processConfiguration($this->getConfiguration($configs, $container), $configs);

        $container->registerForAutoconfiguration(AttestationStatementSupport::class)->addTag(
            AttestationStatementSupportCompilerPass::TAG
        );
        $container->registerForAutoconfiguration(ExtensionOutputChecker::class)->addTag(
            ExtensionOutputCheckerCompilerPass::TAG
        );
        $container->registerForAutoconfiguration(CanDispatchEvents::class)->addTag(
            EventDispatcherSetterCompilerPass::TAG
        );
        $container->registerForAutoconfiguration(CanLogData::class)->addTag(LoggerSetterCompilerPass::TAG);
        $container->registerForAutoconfiguration(Algorithm::class)->addTag(CoseAlgorithmCompilerPass::TAG);
        $container->setAlias(OptionsStorage::class, $config['options_storage']);

        // @deprecated Will be removed in 6.0.0
        $container->setParameter('webauthn.ceremony_origin_pinning', $config['ceremony_origin_pinning']);
        $container->setParameter('webauthn.related_origins.origins', $config['related_origins']['origins']);
        $container->setParameter(
            'webauthn.related_origins.label_limit_check',
            $config['related_origins']['label_limit_check']
        );
        if ($config['related_origins']['public_suffix_resolver'] !== null) {
            $container->setAlias(PublicSuffixResolver::class, $config['related_origins']['public_suffix_resolver']);
        }
        $container->setAlias('webauthn.event_dispatcher', $config['event_dispatcher']);
        $container->setAlias('webauthn.clock', $config['clock']);
        if ($config['top_origin_validator'] !== null) {
            $container->setAlias(TopOriginValidator::class, $config['top_origin_validator']);
        }
        $container->setAlias('webauthn.http_client', $config['http_client']);
        $container->setAlias('webauthn.logger', $config['logger']);

        $container->setAlias(FakeCredentialGenerator::class, $config['fake_credential_generator']);
        $container->setAlias(CredentialRecordRepositoryInterface::class, $config['credential_repository']);
        $container->setAlias(PublicKeyCredentialUserEntityRepositoryInterface::class, $config['user_repository']);

        $container->setAlias(CounterChecker::class, $config['counter_checker']);

        $loader = new PhpFileLoader($container, new FileLocator(__DIR__ . '/../Resources/config/'));
        $this->loadMetadataServices($container, $loader, $config['metadata']);

        $container->setParameter('webauthn.creation_profiles', $config['creation_profiles']);
        $container->setParameter('webauthn.request_profiles', $config['request_profiles']);
        $container->setParameter('webauthn.client_override_policy', $config['client_override_policy']);

        $this->loadPasskeyEndpointsConfig($container, $config['passkey_endpoints']);

        $loader->load('services.php');
        $loader->load('cose.php');
        $loader->load('security.php');
        $this->loadUnmappedEntityGuard($container);

        if ($container->hasParameter('kernel.debug') && $container->getParameter('kernel.debug') === true) {
            $loader->load('dev_services.php');
        }
    }

    /**
     * @param array<array-key, mixed> $config
     */
    public function getConfiguration(array $config, ContainerBuilder $container): ConfigurationInterface
    {
        return new Configuration($this->alias);
    }

    public function prepend(ContainerBuilder $container): void
    {
        $config = $this->getDoctrineBundleConfiguration($container);
        if (! is_array($config)) {
            return;
        }
        /** @var array{dbal?: array{types?: array<string, class-string>}} $config */
        $types = $config['dbal']['types'] ?? [];
        $types += [
            'attested_credential_data' => DbalType\AttestedCredentialDataType::class,
            'aaguid' => DbalType\AAGUIDDataType::class,
            'base64' => DbalType\Base64BinaryDataType::class,
            'public_key_credential_descriptor' => DbalType\PublicKeyCredentialDescriptorType::class,
            'trust_path' => DbalType\TrustPathDataType::class,
        ];
        $config['dbal']['types'] = $types;
        $container->prependExtensionConfig('doctrine', $config);
    }

    /**
     * Returns the first configuration set for DoctrineBundle, the one the DBAL types are added to. Since Symfony 8.2,
     * ContainerBuilder::getExtensionConfig() no longer promises that each configuration is an array.
     *
     * @return array<mixed>|null
     */
    private function getDoctrineBundleConfiguration(ContainerBuilder $container): ?array
    {
        if (! $container->hasParameter('kernel.bundles')) {
            return null;
        }
        $bundles = $container->getParameter('kernel.bundles');
        if (! is_array($bundles) || ! array_key_exists('DoctrineBundle', $bundles)) {
            return null;
        }
        $config = current($container->getExtensionConfig('doctrine'));

        return is_array($config) ? $config : null;
    }

    /**
     * Without Doctrine ORM, there is no entity to check. Without DoctrineBundle, the tag is ignored and the unused
     * service is removed.
     */
    private function loadUnmappedEntityGuard(ContainerBuilder $container): void
    {
        if (! class_exists(LoadClassMetadataEventArgs::class)) {
            return;
        }
        $container->register(UnmappedEntityListener::class, UnmappedEntityListener::class)
            ->addTag('doctrine.event_listener', [
                'event' => 'loadClassMetadata',
            ]);
    }

    /**
     * @param array{enabled: bool, mds_repository: string, status_report_repository: string, certificate_chain_checker: string, require_statement: bool, enterprise_attestation_trust_anchors: array<string>} $config
     */
    private function loadMetadataServices(ContainerBuilder $container, FileLoader $loader, array $config): void
    {
        if ($config['enabled'] === false) {
            return;
        }
        $container->setAlias(MetadataStatementRepository::class, $config['mds_repository']);
        $container->setAlias(StatusReportRepository::class, $config['status_report_repository']);
        $container->setAlias(CertificateChainValidator::class, $config['certificate_chain_checker']);
        $container->setParameter('webauthn.metadata.require_statement', $config['require_statement']);
        $container->setParameter(
            'webauthn.metadata.enterprise_attestation_trust_anchors',
            $config['enterprise_attestation_trust_anchors']
        );
        $loader->load('metadata_statement_supports.php');
    }

    /**
     * @param array{enabled: bool, enroll: string|array<string, mixed>|null, manage: string|array<string, mixed>|null, prf_usage_details: string|array<string, mixed>|null} $config
     */
    private function loadPasskeyEndpointsConfig(ContainerBuilder $container, array $config): void
    {
        $container->setParameter('webauthn.passkey_endpoints.enabled', $config['enabled'] ?? false);
        $container->setParameter('webauthn.passkey_endpoints.enroll', $config['enroll'] ?? null);
        $container->setParameter('webauthn.passkey_endpoints.manage', $config['manage'] ?? null);
        $container->setParameter('webauthn.passkey_endpoints.prf_usage_details', $config['prf_usage_details'] ?? null);
    }
}
