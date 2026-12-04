<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Firewall;

use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\Test;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\Tests\Bundle\Functional\AttestationDirectAppKernel;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;
use Webauthn\Tests\Functional\SoftwareAuthenticator;

/**
 * Through the firewall registration, with direct attestation and the metadata service enabled: a software
 * authenticator claims the AAGUID of a model listed in the metadata ("Security Key by Yubico") and signs a packed
 * statement with an attestation certificate it made itself. It sends "x5c" as the CBOR map {1: genuine, 0: self-made},
 * where the genuine entry is the public attestation certificate of a real security key.
 *
 * The statement support read the certificate under the key 0 while the certificate chain validation started from the
 * first entry and stopped at the trust anchor: the registration was stored as a basic attestation of the claimed model.
 * "x5c" must be a CBOR array, and the statement is now refused when it is loaded.
 *
 * @internal
 */
final class AttestationCertificateListTest extends WebauthnTestCase
{
    /**
     * The AAGUID of tests/metadataStatements/yubikey.json.
     */
    private const SECURITY_KEY_BY_YUBICO = 'f8a011f3-8c0a-4d15-8006-17111f9edc7d';

    #[Test]
    public function aStatementWhoseCertificatesAreSentAsAMapIsRefused(): void
    {
        $browser = static::createClient([], [
            'HTTPS' => 'on',
            'HTTP_HOST' => 'localhost',
        ]);
        $username = 'visitor-' . bin2hex(random_bytes(8));
        [$selfMadeCertificate, $selfMadeKey] = SoftwareAuthenticator::selfSignedAttestationCertificate();
        $genuineCertificate = PEM::fromString(
            (string) file_get_contents(__DIR__ . '/../../../library/certificates/yubico-u2f-ee-serial-1955003842.crt')
        )->data();

        $options = $this->postJson($browser, '/api/register/options', json_encode([
            'username' => $username,
            'displayName' => $username,
        ], JSON_THROW_ON_ERROR));

        $publicKeyCredential = SoftwareAuthenticator::packed(
            Base64UrlSafe::decodeNoPadding($options['challenge']),
            self::SECURITY_KEY_BY_YUBICO,
            [
                1 => $genuineCertificate,
                0 => $selfMadeCertificate,
            ],
            $selfMadeKey
        );
        $result = $this->postJson($browser, '/api/register', $publicKeyCredential);
        static::assertSame('error', $result['status']);
        static::assertStringContainsString(
            'The attestation statement value "x5c" must be a list with at least one certificate.',
            (string) $result['errorMessage']
        );

        $credentialId = json_decode($publicKeyCredential, true, 512, JSON_THROW_ON_ERROR)['rawId'];
        static::assertNull(
            static::getContainer()
                ->get(PublicKeyCredentialSourceRepository::class)
                ->findOneByCredentialId(Base64UrlSafe::decodeNoPadding($credentialId))
        );
    }

    protected static function getKernelClass(): string
    {
        return AttestationDirectAppKernel::class;
    }

    /**
     * @return array<string, mixed>
     */
    private function postJson(KernelBrowser $browser, string $path, string $body): array
    {
        $browser->request(Request::METHOD_POST, $path, [], [], [
            'CONTENT_TYPE' => 'application/json',
        ], $body);

        return json_decode((string) $browser->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
    }
}
