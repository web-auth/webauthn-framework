<?php

declare(strict_types=1);

namespace Webauthn\Tests\Functional;

use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use Throwable;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\AbstractTestCase;

/**
 * "x5c" is a CBOR array: the attestation certificate first, then its certificate chain. A CBOR map is decoded into an
 * array that keeps the keys and the order the client gave its entries. The certificate under the key 0, which the
 * attestation statement supports read, could then differ from the first entry, which the certificate chain validator
 * takes as the end-entity certificate.
 *
 * @internal
 */
final class AttestationCertificateListTest extends AbstractTestCase
{
    private const NULL_AAGUID = '00000000-0000-0000-0000-000000000000';

    private const YUBICO_AAGUID = 'f8a011f3-8c0a-4d15-8006-17111f9edc7d';

    private const NOT_A_LIST = 'The attestation statement value "x5c" must be a list with at least one certificate.';

    /**
     * The client holds a certificate it issued to itself and the genuine attestation certificate of a Yubico security
     * key, whose key it does not have. The statement is signed with the key of the self-issued one. As a list, in
     * either order, the two certificates are rejected. As the map {1: genuine, 0: self-issued}, the signature used to
     * be verified with the self-issued certificate while the chain validation stopped at the genuine one, so a software
     * key was recorded as a "basic" attestation of the Yubico model.
     *
     * @param array<int, string> $x5c
     */
    #[Test]
    #[DataProvider('certificatesOfAPackedStatementSignedWithASelfIssuedCertificate')]
    public function aPackedStatementSignedWithAnotherKeyThanItsAttestationCertificateIsRejected(
        array $x5c,
        OpenSSLAsymmetricKey $selfIssuedKey,
        string $expectedMessage
    ): void {
        $options = self::creationOptions();

        $this->expectException(Throwable::class);
        $this->expectExceptionMessage($expectedMessage);

        $publicKeyCredential = $this->getSerializer()
            ->deserialize(
                SoftwareAuthenticator::packed($options->challenge, self::YUBICO_AAGUID, $x5c, $selfIssuedKey),
                PublicKeyCredential::class,
                'json'
            );
        $this->getAuthenticatorAttestationResponseValidator()
            ->check($publicKeyCredential->response, $options, 'localhost');
    }

    /**
     * @return iterable<string, array{array<int, string>, OpenSSLAsymmetricKey, string}>
     */
    public static function certificatesOfAPackedStatementSignedWithASelfIssuedCertificate(): iterable
    {
        [$selfIssued, $selfIssuedKey] = SoftwareAuthenticator::selfSignedAttestationCertificate();
        $genuine = self::genuineCertificate();

        yield 'a list, the self-issued certificate first' => [
            [$selfIssued, $genuine],
            $selfIssuedKey,
            'Unable to validate the certificate chain.',
        ];
        yield 'a list, the genuine certificate first' => [
            [$genuine, $selfIssued],
            $selfIssuedKey,
            'Invalid attestation statement.',
        ];
        yield 'a map, the genuine certificate first and the self-issued one under the key 0' => [
            [
                1 => $genuine,
                0 => $selfIssued,
            ],
            $selfIssuedKey,
            self::NOT_A_LIST,
        ];
        yield 'a map, the self-issued certificate alone under another key than 0' => [
            [
                1 => $selfIssued,
            ],
            $selfIssuedKey,
            self::NOT_A_LIST,
        ];
    }

    /**
     * The "apple" format has no signature: the chain validation is all that ties the credential certificate to a trust
     * anchor. The Metadata Statement of the null AAGUID lists the Yubico U2F root, which issued the genuine
     * certificate, so the same map used to record a self-made credential certificate as an "anonca" attestation.
     */
    #[Test]
    public function anAppleStatementWhoseCredentialCertificateIsNotTheFirstEntryIsRejected(): void
    {
        $options = self::creationOptions();
        $genuine = self::genuineCertificate();

        $this->expectException(Throwable::class);
        $this->expectExceptionMessage(self::NOT_A_LIST);

        $publicKeyCredential = $this->getSerializer()
            ->deserialize(
                SoftwareAuthenticator::apple(
                    $options->challenge,
                    self::NULL_AAGUID,
                    static fn (string $credentialCertificate): array => [
                        1 => $genuine,
                        0 => $credentialCertificate,
                    ]
                ),
                PublicKeyCredential::class,
                'json'
            );
        $this->getAuthenticatorAttestationResponseValidator()
            ->check($publicKeyCredential->response, $options, 'localhost');
    }

    private static function creationOptions(): PublicKeyCredentialCreationOptions
    {
        return PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('My application', 'localhost'),
            PublicKeyCredentialUserEntity::create('mallory', random_bytes(32), 'Mallory'),
            random_bytes(32),
            [],
            null,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT
        );
    }

    /**
     * @return string The DER of the attestation certificate of a Yubico security key, which is public
     */
    private static function genuineCertificate(): string
    {
        return PEM::fromString(
            (string) file_get_contents(__DIR__ . '/../certificates/yubico-u2f-ee-serial-1955003842.crt')
        )->data();
    }
}
