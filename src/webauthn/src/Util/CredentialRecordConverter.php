<?php

declare(strict_types=1);

namespace Webauthn\Util;

use Webauthn\CredentialRecord;

/**
 * Utility class to convert subclasses of CredentialRecord into CredentialRecord instances.
 */
final class CredentialRecordConverter
{
    /**
     * Converts a CredentialRecord (or subclass) to a pure CredentialRecord.
     *
     * If the input is already a pure CredentialRecord, it is returned as-is. Otherwise, a new CredentialRecord is
     * created to strip the subclass.
     *
     * @param CredentialRecord $source The source credential to convert
     * @return CredentialRecord The converted credential record
     */
    public static function toCredentialRecord(CredentialRecord $source): CredentialRecord
    {
        if ($source::class === CredentialRecord::class) {
            return $source;
        }

        return CredentialRecord::create(
            $source->publicKeyCredentialId,
            $source->type,
            $source->transports,
            $source->attestationType,
            $source->trustPath,
            $source->aaguid,
            $source->credentialPublicKey,
            $source->userHandle,
            $source->counter,
            $source->otherUI,
            $source->backupEligible,
            $source->backupStatus,
            $source->uvInitialized,
            $source->rpId,
        );
    }

    /**
     * Converts an array of CredentialRecord (or subclass) instances to pure CredentialRecord instances.
     *
     * @param CredentialRecord[] $sources Array of credential records
     * @return CredentialRecord[] Array of credential records
     */
    public static function toCredentialRecords(array $sources): array
    {
        return array_map(self::toCredentialRecord(...), $sources);
    }
}
