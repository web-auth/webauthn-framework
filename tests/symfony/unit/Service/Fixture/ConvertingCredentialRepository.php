<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Service\Fixture;

use RuntimeException;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Behaves like a repository that converts its own rows into credential records: a record handed out is detached from
 * the store, so a change made to it is lost unless the record is saved.
 */
final class ConvertingCredentialRepository implements CredentialRecordRepositoryInterface, CanSaveCredentialRecord
{
    public int $saveCount = 0;

    public function __construct(
        private CredentialRecord $record,
        private readonly bool $failsOnSave = false,
    ) {
        $this->record = clone $record;
    }

    public function findOneByCredentialId(string $publicKeyCredentialId): ?CredentialRecord
    {
        return $this->record->publicKeyCredentialId === $publicKeyCredentialId ? clone $this->record : null;
    }

    /**
     * @return array<CredentialRecord>
     */
    public function findAllForUserEntity(PublicKeyCredentialUserEntity $publicKeyCredentialUserEntity): array
    {
        return $this->record->userHandle === $publicKeyCredentialUserEntity->id ? [clone $this->record] : [];
    }

    public function saveCredentialRecord(CredentialRecord $credentialRecord): void
    {
        if ($this->failsOnSave) {
            throw new RuntimeException('The store is unavailable.');
        }

        ++$this->saveCount;
        $this->record = clone $credentialRecord;
    }
}
