<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Service\Fixture;

use Webauthn\Bundle\Repository\CanSaveCredentialSource;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialSource;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Same as {@see ConvertingCredentialRepository}, for a repository that only knows the save interface deprecated in 5.3.
 */
final class LegacyConvertingCredentialRepository implements CredentialRecordRepositoryInterface, CanSaveCredentialSource
{
    public function __construct(
        private CredentialRecord $record,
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

    public function saveCredentialSource(PublicKeyCredentialSource $publicKeyCredentialSource): void
    {
        $this->record = clone $publicKeyCredentialSource;
    }
}
