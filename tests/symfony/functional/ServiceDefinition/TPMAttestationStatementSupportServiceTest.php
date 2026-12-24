<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\ServiceDefinition;

use const E_USER_DEPRECATED;
use Matthias\SymfonyDependencyInjectionTest\PhpUnit\AbstractExtensionTestCase;
use PHPUnit\Framework\Attributes\Test;
use function restore_error_handler;
use function set_error_handler;
use Webauthn\AttestationStatement\TPMAttestationStatementSupport;
use Webauthn\Bundle\DependencyInjection\WebauthnExtension;

/**
 * Some TPMs sign their attestation statement with RS1 (RSASSA-PKCS1-v1_5 with SHA-1), which cose-lib verifies without
 * a warning only when the algorithm is acknowledged. The TPM attestation statement support acknowledges it only when
 * the application enables "metadata.tpm_acknowledge_insecure_algorithm". The option is deprecated since 5.4.0: 6.0.0
 * rejects these statements, acknowledged or not.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/999
 * @internal
 */
final class TPMAttestationStatementSupportServiceTest extends AbstractExtensionTestCase
{
    private const DEPRECATION = 'Since web-auth/webauthn-symfony-bundle 5.4.0: The "webauthn.metadata.tpm_acknowledge_insecure_algorithm" option is deprecated and will be removed in 6.0.0, which rejects the TPM attestation statements signed with RS1.';

    #[Test]
    public function theInsecureAlgorithmIsNotAcknowledgedByDefault(): void
    {
        $this->load([
            'clock' => 'system',
            'metadata' => [
                'enabled' => true,
                'mds_repository' => 'app.metadata_statement_repository',
                'status_report_repository' => 'app.status_report_repository',
            ],
        ]);

        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            TPMAttestationStatementSupport::class,
            1,
            '%webauthn.metadata.tpm_acknowledge_insecure_algorithm%'
        );
        $this->assertContainerBuilderHasParameter('webauthn.metadata.tpm_acknowledge_insecure_algorithm', false);
    }

    #[Test]
    public function theApplicationCanAcknowledgeTheInsecureAlgorithm(): void
    {
        $this->load([
            'clock' => 'system',
            'metadata' => [
                'enabled' => true,
                'mds_repository' => 'app.metadata_statement_repository',
                'status_report_repository' => 'app.status_report_repository',
                'tpm_acknowledge_insecure_algorithm' => true,
            ],
        ]);

        $this->assertContainerBuilderHasServiceDefinitionWithArgument(
            TPMAttestationStatementSupport::class,
            1,
            '%webauthn.metadata.tpm_acknowledge_insecure_algorithm%'
        );
        $this->assertContainerBuilderHasParameter('webauthn.metadata.tpm_acknowledge_insecure_algorithm', true);
    }

    #[Test]
    public function acknowledgingTheInsecureAlgorithmIsDeprecated(): void
    {
        $deprecations = $this->loadAndCaptureDeprecations([
            'tpm_acknowledge_insecure_algorithm' => true,
        ]);

        static::assertContains(self::DEPRECATION, $deprecations);
    }

    #[Test]
    public function leavingTheInsecureAlgorithmUnacknowledgedIsNotDeprecated(): void
    {
        $deprecations = $this->loadAndCaptureDeprecations([]);

        static::assertNotContains(self::DEPRECATION, $deprecations);
    }

    protected function getContainerExtensions(): array
    {
        return [new WebauthnExtension('webauthn')];
    }

    /**
     * @param array<string, bool> $metadata
     *
     * @return list<string>
     */
    private function loadAndCaptureDeprecations(array $metadata): array
    {
        $deprecations = [];
        set_error_handler(static function (int $type, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $this->load([
                'clock' => 'system',
                'metadata' => [
                    'enabled' => true,
                    'mds_repository' => 'app.metadata_statement_repository',
                    'status_report_repository' => 'app.status_report_repository',
                ] + $metadata,
            ]);
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }
}
