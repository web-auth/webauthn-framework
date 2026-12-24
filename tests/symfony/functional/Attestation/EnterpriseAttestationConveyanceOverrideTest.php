<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Attestation;

use const JSON_THROW_ON_ERROR;
use OpenSSLAsymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\Tests\Bundle\Functional\EnterpriseAttestationAppKernel;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;
use Webauthn\Tests\Functional\SoftwareAuthenticator;
use Webauthn\Tests\PackedAttestationFixture;
use Webauthn\TrustPath\CertificateTrustPath;

/**
 * The creation profile requests enterprise attestation, the root CA of the organization is pinned with
 * "metadata.enterprise_attestation_trust_anchors" and the default client override policy applies. Two authenticators
 * of the same model register, through the firewall or through a creation controller: the one the organization
 * manages, whose attestation certificate chains to the pinned root CA, and a retail one, whose certificate chains to
 * the root CA of the maker that the metadata list for the model.
 *
 * The pinned trust anchors apply when the stored options ask for the "enterprise" conveyance, so that conveyance has
 * to be the choice of the server alone: whatever the options request asks for, the options keep "enterprise" and the
 * retail authenticator is refused.
 *
 * @internal
 */
final class EnterpriseAttestationConveyanceOverrideTest extends WebauthnTestCase
{
    private const CERTIFICATES = __DIR__ . '/../../../library/certificates/enterprise-attestation/';

    private const ROUTES = [
        'firewall' => ['/api/register/options', '/api/register'],
        'creation controller' => ['/signup/options', '/signup'],
    ];

    private const OPTIONS_REQUESTS = [
        'no attestation member' => [],
        'the client asks for none' => [
            'attestation' => PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ],
        'the client asks for indirect' => [
            'attestation' => PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
        ],
        'the client asks for direct' => [
            'attestation' => PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
        ],
    ];

    #[Test]
    public function theEnterpriseAttestationKernelUsesPathsSpecificToTheCheckout(): void
    {
        $kernel = new EnterpriseAttestationAppKernel('test');
        $directory = sys_get_temp_dir() . '/webauthn-enterprise-attestation/' . hash('sha256', $kernel->getProjectDir());

        static::assertSame($directory . '/cache/test', $kernel->getCacheDir());
        static::assertSame($directory . '/logs', $kernel->getLogDir());
    }

    /**
     * @return iterable<string, array{string, string, array<string, string>}>
     */
    public static function registrations(): iterable
    {
        foreach (self::ROUTES as $route => [$optionsPath, $resultPath]) {
            foreach (self::OPTIONS_REQUESTS as $description => $optionsRequestMembers) {
                yield $route . ', ' . $description => [$optionsPath, $resultPath, $optionsRequestMembers];
            }
        }
    }

    /**
     * @param array<string, string> $optionsRequestMembers
     */
    #[Test]
    #[DataProvider('registrations')]
    public function anAuthenticatorTheOrganizationManagesIsRegistered(
        string $optionsPath,
        string $resultPath,
        array $optionsRequestMembers
    ): void {
        $browser = $this->createBrowser();

        $publicKeyCredential = $this->attest(
            $browser,
            $optionsPath,
            $optionsRequestMembers,
            PackedAttestationFixture::ORGANIZATION
        );
        $result = $this->postJson($browser, $resultPath, $publicKeyCredential);
        static::assertSame('ok', $result['status']);

        $credentialRecord = static::getContainer()
            ->get(PublicKeyCredentialSourceRepository::class)
            ->findOneByCredentialId(self::credentialId($publicKeyCredential));
        static::assertNotNull($credentialRecord);
        static::assertSame(AttestationStatement::TYPE_BASIC, $credentialRecord->attestationType);
        static::assertInstanceOf(CertificateTrustPath::class, $credentialRecord->trustPath);
        static::assertSame(1, openssl_x509_verify(
            $credentialRecord->trustPath->certificates[0],
            PackedAttestationFixture::rootCertificate(PackedAttestationFixture::ORGANIZATION)
        ));
    }

    /**
     * @param array<string, string> $optionsRequestMembers
     */
    #[Test]
    #[DataProvider('registrations')]
    public function aRetailAuthenticatorOfTheSameModelIsRefused(
        string $optionsPath,
        string $resultPath,
        array $optionsRequestMembers
    ): void {
        $browser = $this->createBrowser();

        $publicKeyCredential = $this->attest(
            $browser,
            $optionsPath,
            $optionsRequestMembers,
            PackedAttestationFixture::VENDOR
        );
        $result = $this->postJson($browser, $resultPath, $publicKeyCredential);
        static::assertSame('error', $result['status']);
        static::assertSame('Unable to validate the certificate chain.', $result['errorMessage']);

        static::assertNull(
            static::getContainer()
                ->get(PublicKeyCredentialSourceRepository::class)
                ->findOneByCredentialId(self::credentialId($publicKeyCredential))
        );
    }

    protected static function getKernelClass(): string
    {
        return EnterpriseAttestationAppKernel::class;
    }

    private function createBrowser(): KernelBrowser
    {
        return static::createClient([], [
            'HTTPS' => 'on',
            'HTTP_HOST' => 'localhost',
        ]);
    }

    /**
     * Asks for the options as a new visitor, then has the authenticator whose attestation certificate $issuer issued
     * answer them. Whatever the options request asks for, the options keep the conveyance of the profile.
     *
     * @param array<string, string> $optionsRequestMembers
     */
    private function attest(
        KernelBrowser $browser,
        string $optionsPath,
        array $optionsRequestMembers,
        string $issuer
    ): string {
        $username = 'visitor-' . bin2hex(random_bytes(8));
        $options = $this->postJson($browser, $optionsPath, json_encode(array_merge([
            'username' => $username,
            'displayName' => $username,
        ], $optionsRequestMembers), JSON_THROW_ON_ERROR));
        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
            $options['attestation']
        );

        $attestationKey = openssl_pkey_get_private(
            (string) file_get_contents(self::CERTIFICATES . $issuer . '-attestation-key.pem')
        );
        static::assertInstanceOf(OpenSSLAsymmetricKey::class, $attestationKey);

        return SoftwareAuthenticator::packed(
            Base64UrlSafe::decodeNoPadding($options['challenge']),
            PackedAttestationFixture::VENDOR_AAGUID,
            [PackedAttestationFixture::der(PackedAttestationFixture::attestationCertificate($issuer))],
            $attestationKey
        );
    }

    private static function credentialId(string $publicKeyCredential): string
    {
        return Base64UrlSafe::decodeNoPadding(
            json_decode($publicKeyCredential, true, 512, JSON_THROW_ON_ERROR)['rawId']
        );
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
