<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit;

use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\Tests\AbstractTestCase;
use Webauthn\TrustPath\EmptyTrustPath;
use Webauthn\Util\CredentialRecordConverter;

/**
 * @internal
 */
final class CredentialRecordConverterTest extends AbstractTestCase
{
    #[Test]
    public function canConvertASubclassToCredentialRecord(): void
    {
        $credentialId = 'test-credential-id';
        $userHandle = 'test-user-handle';
        $counter = 42;
        $aaguid = Uuid::v4();
        $publicKey = 'test-public-key';
        $transports = ['usb', 'nfc'];

        $subclass = new ApplicationCredentialRecord(
            $credentialId,
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            $transports,
            'none',
            EmptyTrustPath::create(),
            $aaguid,
            $publicKey,
            $userHandle,
            $counter,
            [
                'custom' => 'data',
            ],
            true,
            false,
            true,
            'example.com'
        );

        $credentialRecord = CredentialRecordConverter::toCredentialRecord($subclass);

        static::assertSame(CredentialRecord::class, $credentialRecord::class);
        static::assertSame($credentialId, $credentialRecord->publicKeyCredentialId);
        static::assertSame(PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY, $credentialRecord->type);
        static::assertSame($transports, $credentialRecord->transports);
        static::assertSame('none', $credentialRecord->attestationType);
        static::assertInstanceOf(EmptyTrustPath::class, $credentialRecord->trustPath);
        static::assertSame($aaguid, $credentialRecord->aaguid);
        static::assertSame($publicKey, $credentialRecord->credentialPublicKey);
        static::assertSame($userHandle, $credentialRecord->userHandle);
        static::assertSame($counter, $credentialRecord->counter);
        static::assertSame([
            'custom' => 'data',
        ], $credentialRecord->otherUI);
        static::assertTrue($credentialRecord->backupEligible);
        static::assertFalse($credentialRecord->backupStatus);
        static::assertTrue($credentialRecord->uvInitialized);
        static::assertSame('example.com', $credentialRecord->rpId);
    }

    #[Test]
    public function canConvertArrayOfSubclassesToCredentialRecords(): void
    {
        $subclass1 = new ApplicationCredentialRecord(
            'id1',
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::v4(),
            'key1',
            'user1',
            1
        );

        $subclass2 = new ApplicationCredentialRecord(
            'id2',
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::v4(),
            'key2',
            'user2',
            2
        );

        $sources = [$subclass1, $subclass2];
        $records = CredentialRecordConverter::toCredentialRecords($sources);

        static::assertCount(2, $records);
        static::assertContainsOnlyInstancesOf(CredentialRecord::class, $records);
        static::assertSame('id1', $records[0]->publicKeyCredentialId);
        static::assertSame('id2', $records[1]->publicKeyCredentialId);
    }

    #[Test]
    public function conversionPreservesAllData(): void
    {
        $credentialId = 'test-credential-id';
        $userHandle = 'test-user-handle';
        $counter = 99;
        $aaguid = Uuid::v4();
        $publicKey = 'test-public-key';
        $transports = ['usb', 'nfc', 'ble'];
        $otherUI = [
            'foo' => 'bar',
            'nested' => [
                'data' => 'value',
            ],
        ];

        $original = new ApplicationCredentialRecord(
            $credentialId,
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            $transports,
            'packed',
            EmptyTrustPath::create(),
            $aaguid,
            $publicKey,
            $userHandle,
            $counter,
            $otherUI,
            true,
            true,
            false
        );

        $converted = CredentialRecordConverter::toCredentialRecord($original);

        static::assertSame($original->publicKeyCredentialId, $converted->publicKeyCredentialId);
        static::assertSame($original->type, $converted->type);
        static::assertSame($original->transports, $converted->transports);
        static::assertSame($original->attestationType, $converted->attestationType);
        static::assertEquals($original->trustPath, $converted->trustPath);
        static::assertSame($original->aaguid, $converted->aaguid);
        static::assertSame($original->credentialPublicKey, $converted->credentialPublicKey);
        static::assertSame($original->userHandle, $converted->userHandle);
        static::assertSame($original->counter, $converted->counter);
        static::assertSame($original->otherUI, $converted->otherUI);
        static::assertSame($original->backupEligible, $converted->backupEligible);
        static::assertSame($original->backupStatus, $converted->backupStatus);
        static::assertSame($original->uvInitialized, $converted->uvInitialized);
    }

    #[Test]
    public function conversionHandlesNullValues(): void
    {
        $subclass = new ApplicationCredentialRecord(
            'id',
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::v4(),
            'key',
            'user',
            0
        );

        $credentialRecord = CredentialRecordConverter::toCredentialRecord($subclass);

        static::assertNull($credentialRecord->otherUI);
        static::assertNull($credentialRecord->backupEligible);
        static::assertNull($credentialRecord->backupStatus);
        static::assertNull($credentialRecord->uvInitialized);
    }
}
