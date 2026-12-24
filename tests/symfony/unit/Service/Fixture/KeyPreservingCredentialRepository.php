<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Service\Fixture;

use Symfony\Component\Uid\Uuid;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\TrustPath\EmptyTrustPath;

final readonly class KeyPreservingCredentialRepository implements CredentialRecordRepositoryInterface
{
    /**
     * @var array<array-key, CredentialRecord>
     */
    private array $records;

    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     */
    public function __construct(array $credentials, string $userHandle)
    {
        $this->records = array_map(
            static fn (PublicKeyCredentialDescriptor $credential): CredentialRecord => new CredentialRecord(
                publicKeyCredentialId: $credential->id,
                type: $credential->type,
                transports: $credential->transports,
                attestationType: AttestationStatement::TYPE_NONE,
                trustPath: EmptyTrustPath::create(),
                aaguid: Uuid::fromBinary(str_repeat("\0", 16)),
                credentialPublicKey: 'pub-key',
                userHandle: $userHandle,
                counter: 0,
            ),
            $credentials,
        );
    }

    public function findOneByCredentialId(string $publicKeyCredentialId): ?CredentialRecord
    {
        foreach ($this->records as $record) {
            if ($record->publicKeyCredentialId === $publicKeyCredentialId) {
                return $record;
            }
        }

        return null;
    }

    /**
     * @return array<array-key, CredentialRecord>
     */
    public function findAllForUserEntity(PublicKeyCredentialUserEntity $publicKeyCredentialUserEntity): array
    {
        return array_filter(
            $this->records,
            static fn (CredentialRecord $record): bool => $record->userHandle === $publicKeyCredentialUserEntity->id,
        );
    }
}
