<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Webauthn\MetadataService\MetadataStatementRepository as MetadataStatementRepositoryInterface;
use Webauthn\MetadataService\Statement\MetadataStatement;
use Webauthn\MetadataService\StatusReportRepository as StatusReportRepositoryInterface;
use Webauthn\Tests\InMemoryMetadata;
use Webauthn\Tests\PackedAttestationFixture;

/**
 * Metadata that only know the authenticator model of {@see PackedAttestationFixture::VENDOR_AAGUID}, with the root CA
 * of its maker as the attestation root certificate.
 */
final readonly class VendorMetadataStatementRepository implements MetadataStatementRepositoryInterface, StatusReportRepositoryInterface
{
    public function findOneByAAGUID(string $aaguid): ?MetadataStatement
    {
        if ($aaguid !== PackedAttestationFixture::VENDOR_AAGUID) {
            return null;
        }

        return InMemoryMetadata::statement($aaguid, [
            base64_encode(
                PackedAttestationFixture::der(
                    PackedAttestationFixture::rootCertificate(PackedAttestationFixture::VENDOR)
                )
            ),
        ]);
    }

    public function findStatusReportsByAAGUID(string $aaguid): array
    {
        return [];
    }
}
