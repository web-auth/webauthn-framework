<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\ServiceDefinition;

use Matthias\SymfonyDependencyInjectionTest\PhpUnit\AbstractExtensionTestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\Reference;
use Webauthn\AttestationStatement\TPMAttestationStatementSupport;
use Webauthn\Bundle\DependencyInjection\WebauthnExtension;

/**
 * The TPM attestation statement support rejects the statements signed with RS1 (RSASSA-PKCS1-v1_5 with SHA-1), so the
 * "metadata.tpm_acknowledge_insecure_algorithm" option, deprecated since 5.4.0, is gone.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/963
 * @internal
 */
final class TPMAttestationStatementSupportServiceTest extends AbstractExtensionTestCase
{
    #[Test]
    public function theSupportOnlyReceivesTheClock(): void
    {
        $this->load([
            'clock' => 'system',
            'metadata' => [
                'enabled' => true,
                'mds_repository' => 'app.metadata_statement_repository',
                'status_report_repository' => 'app.status_report_repository',
            ],
        ]);

        $this->assertContainerBuilderHasService(TPMAttestationStatementSupport::class);
        static::assertEquals(
            [new Reference('webauthn.clock')],
            $this->container->getDefinition(TPMAttestationStatementSupport::class)
                ->getArguments()
        );
        static::assertFalse($this->container->hasParameter('webauthn.metadata.tpm_acknowledge_insecure_algorithm'));
    }

    #[Test]
    public function theInsecureAlgorithmCannotBeAcknowledged(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('Unrecognized option "tpm_acknowledge_insecure_algorithm" under "webauthn.metadata"');

        $this->load([
            'clock' => 'system',
            'metadata' => [
                'enabled' => true,
                'mds_repository' => 'app.metadata_statement_repository',
                'status_report_repository' => 'app.status_report_repository',
                'tpm_acknowledge_insecure_algorithm' => true,
            ],
        ]);
    }

    protected function getContainerExtensions(): array
    {
        return [new WebauthnExtension('webauthn')];
    }
}
