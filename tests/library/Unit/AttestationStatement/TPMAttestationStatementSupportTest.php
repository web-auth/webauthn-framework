<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\AttestationStatement;

use CBOR\ByteStringObject;
use CBOR\Decoder;
use CBOR\ListObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\StringStream;
use CBOR\TextStringObject;
use DateTimeImmutable;
use const E_USER_WARNING;
use Ergebnis\PHPUnit\SlowTestDetector\Attribute\MaximumDuration;
use const JSON_THROW_ON_ERROR;
use const OPENSSL_ALGO_SHA256;
use const OPENSSL_KEYTYPE_RSA;
use ParagonIE\ConstantTime\Base64UrlSafe;
use const PHP_EOL;
use PHPUnit\Framework\Attributes\Test;
use function restore_error_handler;
use function set_error_handler;
use function strlen;
use function substr;
use function unpack;
use Webauthn\AttestationStatement\AttestationStatement;
use Webauthn\AttestationStatement\TPMAttestationStatementSupport;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\Exception\AttestationStatementLoadingException;
use Webauthn\Exception\InvalidAttestationStatementException;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\AbstractTestCase;

/**
 * The fixture is a registration made with Windows Hello on a Nuvoton TPM. Its attestation statement is signed with
 * RS1 (alg -65535, RSASSA-PKCS1-v1_5 with SHA-1), which the support rejects before asking cose-lib for the SHA-1
 * digest. The leaf certificate of the statement expires on 2027-06-03, so the clock is set within its validity
 * period.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/963
 * @see https://github.com/web-auth/webauthn-framework/issues/999
 * @internal
 */
final class TPMAttestationStatementSupportTest extends AbstractTestCase
{
    private const RS1_REJECTION = 'The attestation statement is signed with RS1 (RSASSA-PKCS1-v1_5 with SHA-1), which is not accepted.';

    private const SHA1_TPM_REGISTRATION = '{"id":"BoLAd0jIDI0ztrH1N45XQ_0w_N5ndt3hpNixQi3J2No", "rawId":"BoLAd0jIDI0ztrH1N45XQ_0w_N5ndt3hpNixQi3J2No", "response":{"attestationObject":"o2NmbXRjdHBtZ2F0dFN0bXSmY2FsZzn__mNzaWdZAQAzaz3HmrpCUlkEV2iv-TF2_y0MD7MVc0rLyuD_Ah3X9vx3G21WgeI89PyyvEYw3yEUUdO7sn6YxubMfuePpuSawYKAeSbw3O4LkMDC2fqZmlLyTfoC8L1_8vExv6mWPN7H5U6E_K7IZ38H3mO736ie-mDyoXxalj4WkA9zjKXJM5t7GhHQAqtDaX4HmM47pFH25atgQnoLdB0MTzh6jgYjIiDrMSOqhrQYskiaX_LFfKTiWfviwMOYcMA8FkRPc05LKvPTxp-bx_ghHrd_gIAUA3MjfElVYCVfveMnI61ZwARnf0cTrFp7vfga85YeAXaLOu29JifjodW6DsjL_dnXY3ZlcmMyLjBjeDVjglkFtTCCBbEwggOZoAMCAQICEAaSyUKea0mgpfZbwvZ7byMwDQYJKoZIhvcNAQELBQAwQTE_MD0GA1UEAxM2RVVTLU5UQy1LRVlJRC0yM0Y0RTIyQUQzQkUzNzRBNDQ5NzcyOTU0QUEyODNBRUQ3NTI1NzJFMB4XDTIxMTEyNTIxMzA1NFoXDTI3MDYwMzE3NTE0N1owADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANwiGFmQdIOYto4qGegANWT-LdSr5T5_tj7E_aKtLSNP8bqc6eP11VvCi9ZFnbjiFxi1NdY2GAbUDb3zr1PnZpOcwvn1gh704PLtkZYFkwvFRvm5bIvtsuqYgn71MCup1GCTeJ3EcylidbVpmwX5s9XK5vyRsMpQ1TxPwxPq32toIBcQ3pgZyb9Ic_m1IfWE_hC_XlwZzqfFnFL7XszCGwJmziFjML9VeBrdv0dkrDWMv1sNI1PDDm_JQ8iZwZ83At3qsgnmwN4zudOMUPRMJBNeiVBj9GjW7tV9tSG2Oa_F_JUo0b1Gr_y08PSMhAckj6ZaR8_EBppoty9CbTm65nsCAwEAAaOCAeQwggHgMA4GA1UdDwEB_wQEAwIHgDAMBgNVHRMBAf8EAjAAMG0GA1UdIAEB_wRjMGEwXwYJKwYBBAGCNxUfMFIwUAYIKwYBBQUHAgIwRB5CAFQAQwBQAEEAIAAgAFQAcgB1AHMAdABlAGQAIAAgAFAAbABhAHQAZgBvAHIAbQAgACAASQBkAGUAbgB0AGkAdAB5MBAGA1UdJQQJMAcGBWeBBQgDMEoGA1UdEQEB_wRAMD6kPDA6MTgwDgYFZ4EFAgMMBWlkOjcyMBAGBWeBBQICDAdOUENUNzV4MBQGBWeBBQIBDAtpZDo0RTU0NDMwMDAfBgNVHSMEGDAWgBTTjd-fy_wwa14b1TQrBpJk2U7fpTAdBgNVHQ4EFgQUeq9wlX_04m4THgx-yMSO7QwViv8wgbIGCCsGAQUFBwEBBIGlMIGiMIGfBggrBgEFBQcwAoaBkmh0dHA6Ly9hemNzcHJvZGV1c2Fpa3B1Ymxpc2guYmxvYi5jb3JlLndpbmRvd3MubmV0L2V1cy1udGMta2V5aWQtMjNmNGUyMmFkM2JlMzc0YTQ0OTc3Mjk1NGFhMjgzYWVkNzUyNTcyZS8xMzY0YTJkMy1hZTU0LTQ3YjktODdmMy0zMjA1NDE5NDc0MGUuY2VyMA0GCSqGSIb3DQEBCwUAA4ICAQCiPgQwqysYPQpMiRDpxbsx24d1xVX_kiUwwcQJE3mSYvwe4tnaQSHjlfB3OkpDMjotxFl33oUMxxScjSrgp_1o6rdkiO6QvPMgsqDMX4w-dmWn00akwNbMasTxg39Ceqtocw4i-R9AlNwndpe3QUIt8xkQ5dhlcIF8lc1dXmgz4mkMAtOi3VgaNvHTsRF9pLbTczJss608X8b4gHqM4t7lfIcRB8DvSyfXc7T3k21-4_3jvAb2HRoCCAyv8_XXn1UwkWTrXMLUSiE1p5Sl8ba8I_86Hsemsc0aflwRZrrY2pC3aaA3QbbfAyskiaFPw-ZibY9p0_QVq1XhAKa-dDd70mWvTGKQdrqfZI_SC5zccvDAm6aefAfnYBY2fV92ZFriihA2ULcJaESz3X3JkiK4eO1k0T2uf9-rL4lUEADibwpnsZOBeNWBsztvXDmcZGR_MSoRIQygKMw2U7AproqBPDRDFwhS5yc9UHvD6dMZ3PLx4i_eo-BLr-QJ2HARoyK8KuV0xLEq3XyjWdfZDbAueUVgtic14wK9jiSbhycRT2WV3-QU8KPm5_QCt_eBPwY81a-q84jm2ue_ok8-LYrmWpvihqRhFhK9MLVS96QaHeeuDehYNDWsSIVCr9jB-lchueZ-kZqwyl_4pPMrM7wLXBOR-bV5_pAPv3u_RvQmhVkG7zCCBuswggTToAMCAQICEzMAAAQHrjuoB9SvW8wAAAAABAcwDQYJKoZIhvcNAQELBQAwgYwxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xNjA0BgNVBAMTLU1pY3Jvc29mdCBUUE0gUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgMjAxNDAeFw0yMTA2MDMxNzUxNDdaFw0yNzA2MDMxNzUxNDdaMEExPzA9BgNVBAMTNkVVUy1OVEMtS0VZSUQtMjNGNEUyMkFEM0JFMzc0QTQ0OTc3Mjk1NEFBMjgzQUVENzUyNTcyRTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMkPU9X8JhPBwDxmFm84D31b8xN5NQz0XR8Nji_-Z8v3WtC4lSdEwJUwqvZkj5OQ3wPA_6haONcCHzqTZhyz1aheOPhXmEeWFWjEiJFj07crEZb9wM4rM1fdcf3vCQNSSDlogC5AM-tITx31hm0YffIrzM3n70fNBBfvlw8t-yhZVOavj7l29gKsyvkR0IadruvLVWWVeH9rueHVrOwlU4wUJpjD41d4U87M3FgUGK2YacQxT0BPHzaOCTE9YhylG5fA_eCF7Q1SxAe347uIaS6I3GhAootzJy9XYeFp_uhc1Yp2hMh5wdeRkm15WKb7tE9T4vwHp0VCQEkUQn1ClN_s7PpfKNFp-DB9ez0Fh7tqag6AssrKE6LgOjfWDWUcgzgIiFLvv9Gx797IZj8LDazK1iGSqI2D8zmmxnGG47MevfY8q2udJW1G4nOcjw49x6XZHmnT3VpVKcTDbI9bEsyc2R9vngftF9FgnEVdyt-QRqE0UqEXJmjLhcxBMeyFZJd_bEAutSBpWugPk10IPFRkXppsuHMZFHJVP96IWwVmm6Q4mX018K996XDubAGblbhvPzJ9NFL_e7xM2ev3rAalz2CzSLYs48EXym7dqGTnP7F9DaF2O0IHT0GQ951wFVoGmA-IYsTMVsdlhVaImCuHgahu1W94H6BvtDkGGku7AgMBAAGjggGOMIIBijAOBgNVHQ8BAf8EBAMCAoQwGwYDVR0lBBQwEgYJKwYBBAGCNxUkBgVngQUIAzAWBgNVHSAEDzANMAsGCSsGAQQBgjcVHzASBgNVHRMBAf8ECDAGAQH_AgEAMB0GA1UdDgQWBBTTjd-fy_wwa14b1TQrBpJk2U7fpTAfBgNVHSMEGDAWgBR6jArOL0hiF-KU0a5VwVLscXSkVjBwBgNVHR8EaTBnMGWgY6Bhhl9odHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NybC9NaWNyb3NvZnQlMjBUUE0lMjBSb290JTIwQ2VydGlmaWNhdGUlMjBBdXRob3JpdHklMjAyMDE0LmNybDB9BggrBgEFBQcBAQRxMG8wbQYIKwYBBQUHMAKGYWh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0JTIwVFBNJTIwUm9vdCUyMENlcnRpZmljYXRlJTIwQXV0aG9yaXR5JTIwMjAxNC5jcnQwDQYJKoZIhvcNAQELBQADggIBAIQJqhFB71eZzZMq0w866QXDKlHcGyIa_IkTK4p5ejIdIA7FJ8neeVToAKUt9ULEb1Od2ir1y5Qx5Zp_edf4F8aikn-yw61hNB3FQ4iSV49eqEMe2Fx6OMBmHRWGtUjAlf5g_N2Qc6rHela2d69nQbpSF3Nq7AESguXxnoqZ-4CGUW0jC_b93sTd5fESHs_iwFX-zWKCwCXerqCuI3PqYWOlbCnftYhsI1CD638wJxw4YFXdSmOrF8dDnd6tlH_0qCZrBX-k4N-8QgK1-BDYIxmvUBnpLFDDitB2dP6YIglY0VcjkPd3BDmodHknG4GQeAvJKHpqF91Y3K1rOWvn4JqzHFvL3JgXgL7LbC_h9EF50HeHayPCToTS8Pmg_4dfUaCwNlxPvu9GvjrDKDNNEV5T73iWMV_GQbVsx6JULAljCthYLo-55mONDcr1x7kakXlQT-yIdIQ57Ix8eHz_qkJkvWxbw8vOgrXhkLK0jGAvW_YSkTV7G9_TYDJ--8IjPPHC1bexKq72-L7KetwH6LbWHGeYkJnaZ1zqeN4USxyJn8K4uhwnjSeK2sZ942zn5EnZnjd85yfdkPLcQY8xtYiWNjc_PprTrjhLyMO71VdMkTDiTTtDha37qywNISPV7vBv8YDiDjX8ElsWbTHTC0XgBp0h-RkjaRKI5C4eTUebZ3B1YkFyZWFYdgAjAAsABAByACCd_8vzbDg65pn7mGjcbcuJ1xU4hL4oA5IsEkFYv60irgAQABAAAwAQACCweOEk52r8mnJ6y9bsGcM3V4dL1LWt8I67Jjx5mcrFuAAgjwd_jaCEEOAJLV97kX3VgbxzopPYMC4NqEFjD0m55PpoY2VydEluZm9Yof9UQ0eAFwAiAAvgBLotxyAAbygBG4efe84V0SVYnO6xLrYaC1oyLgTt3QAUjcjAdORvuzxCfLBU7KNxPFSPE84AAAAUHn9jxccO2yRJARoXARNN0IPNWxnEACIACxfcHNQuRgb_05OKyBrS_1kY5IYxOl67gTlqkHd4g6slACIAC7tcXSHNTw8ANLeZd3PKooKsgrMIlGD47aunn05BcquwaGF1dGhEYXRhWKRqubvw35oW-R27M7uxMvr50Xx4LEgmxuxw7O5Y2X71KkUAAAAACJhwWMrcS4G24TDeUNy-lgAgBoLAd0jIDI0ztrH1N45XQ_0w_N5ndt3hpNixQi3J2NqlAQIDJiABIVggsHjhJOdq_JpyesvW7BnDN1eHS9S1rfCOuyY8eZnKxbgiWCCPB3-NoIQQ4AktX3uRfdWBvHOik9gwLg2oQWMPSbnk-g", "clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiRTJZZWJNbUc5OTkyWGlhbHBGTDFsa1BwdE9JQlBlS3NwaE5rdDFKY2JLayIsIm9yaWdpbiI6Imh0dHBzOi8vd2ViYXV0aG4uZmlyc3R5ZWFyLmlkLmF1IiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvdGhlcl9rZXlzX2Nhbl9iZV9hZGRlZF9oZXJlIjoiZG8gbm90IGNvbXBhcmUgY2xpZW50RGF0YUpTT04gYWdhaW5zdCBhIHRlbXBsYXRlLiBTZWUgaHR0cHM6Ly9nb28uZ2wveWFiUGV4In0"}, "type":"public-key", "extensions":{"appid":null, "cred_blob":null, "cred_props":{"rk":true}}}';

    protected function setUp(): void
    {
        parent::setUp();

        $this->clock->set(new DateTimeImmutable('2026-01-01T00:00:00+00:00'));
    }

    /**
     * The support rejects the statement itself: cose-lib is never asked for the SHA-1 digest, so it emits no warning.
     */
    #[Test]
    public function aStatementSignedWithSha1IsRejected(): void
    {
        [$response, $attestationStatement] = $this->loadFixture();
        $support = TPMAttestationStatementSupport::create($this->clock);
        $exception = null;
        $warnings = [];
        set_error_handler(static function (int $type, string $message) use (&$warnings): bool {
            $warnings[] = $message;

            return true;
        }, E_USER_WARNING);
        try {
            $support->isValid(
                hash('sha256', $response->clientDataJSON->rawData, true),
                $attestationStatement,
                $response->attestationObject->authData
            );
        } catch (InvalidAttestationStatementException $caught) {
            $exception = $caught;
        } finally {
            restore_error_handler();
        }

        static::assertInstanceOf(InvalidAttestationStatementException::class, $exception);
        static::assertSame(self::RS1_REJECTION, $exception->getMessage());
        static::assertSame($attestationStatement, $exception->attestationStatement);
        static::assertSame([], $warnings);
    }

    /**
     * This test is slow because it is testing the TPM attestation statement, which requires several cryptographic operations.
     */
    #[Test]
    #[MaximumDuration(3000)]
    public function aRegistrationSignedWithSha1IsRejected(): void
    {
        $response = $this->getSerializer()
            ->deserialize(self::SHA1_TPM_REGISTRATION, PublicKeyCredential::class, 'json');
        static::assertInstanceOf(AuthenticatorAttestationResponse::class, $response->response);
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create(),
            PublicKeyCredentialUserEntity::create('j.d', '0123456789', 'John Doe'),
            base64_decode('E2YebMmG9992XialpFL1lkPptOIBPeKsphNkt1JcbKk', true),
            [],
            null,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT
        );

        $this->expectException(InvalidAttestationStatementException::class);
        $this->expectExceptionMessage(self::RS1_REJECTION);

        $this->getAuthenticatorAttestationResponseValidator()
            ->check($response->response, $options, 'webauthn.firstyear.id.au');
    }

    /**
     * Only RS1 is rejected upfront: a statement declaring another algorithm goes on to the usual checks, here the hash
     * of the data to be signed, which no longer matches once the algorithm changed.
     */
    #[Test]
    public function aStatementDeclaringAnotherAlgorithmGoesOnToTheUsualChecks(): void
    {
        [$response, $attestationStatement] = $this->loadFixture();
        $attestationStatement = AttestationStatement::create(
            $attestationStatement->fmt,
            [
                'alg' => -257,
            ] + $attestationStatement->attStmt,
            $attestationStatement->type,
            $attestationStatement->trustPath
        );

        $this->expectException(InvalidAttestationStatementException::class);
        $this->expectExceptionMessage('Invalid attestation hash');

        TPMAttestationStatementSupport::create($this->clock)
            ->isValid(
                hash('sha256', $response->clientDataJSON->rawData, true),
                $attestationStatement,
                $response->attestationObject->authData
            );
    }

    /**
     * The first entry of "x5c" holds two PEM blocks: a certificate the attacker issued to itself, with a space after its
     * BEGIN line, then the genuine AIK certificate of the fixture, whose key the attacker does not have. "certInfo" is
     * signed again with the key of the attacker, with RS256 so that the statement is not rejected for its algorithm.
     * The certificate checks and the chain validation used to read the genuine certificate while OpenSSL verified the
     * signature with the key of the other one, so the statement was accepted.
     */
    #[Test]
    #[MaximumDuration(3000)]
    public function aStatementSignedWithAnotherKeyThanItsAttestationCertificateIsRejected(): void
    {
        $response = $this->getSerializer()
            ->deserialize(self::forgeRegistrationWithTwoCertificatesInOneEntry(), PublicKeyCredential::class, 'json');
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create(),
            PublicKeyCredentialUserEntity::create('j.d', '0123456789', 'John Doe'),
            base64_decode('E2YebMmG9992XialpFL1lkPptOIBPeKsphNkt1JcbKk', true),
            [],
            null,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT
        );

        $this->expectExceptionMessage('RELATIVE-OID must be encoded as a primitive type.');

        $this->getAuthenticatorAttestationResponseValidator()
            ->check($response->response, $options, 'webauthn.firstyear.id.au');
    }

    /**
     * "x5c" is a CBOR array. Sent as a map, the AIK certificate under the key 0, which the support verifies the
     * signature with, would not have to be the first entry, which the certificate chain validator takes as the
     * end-entity certificate. Here the map holds the genuine certificates of the fixture, the issuer first.
     */
    #[Test]
    public function aStatementWhoseCertificatesAreNotAListIsNotLoaded(): void
    {
        $registration = json_decode(self::SHA1_TPM_REGISTRATION, true, 512, JSON_THROW_ON_ERROR);
        $attestationObject = Decoder::create()
            ->decode(StringStream::create(
                Base64UrlSafe::decodeNoPadding($registration['response']['attestationObject'])
            ))
            ->normalize();
        [$aikCertificate, $issuerCertificate] = $attestationObject['attStmt']['x5c'];
        $attestationObject['attStmt']['x5c'] = [
            1 => $issuerCertificate,
            0 => $aikCertificate,
        ];

        $this->expectException(AttestationStatementLoadingException::class);
        $this->expectExceptionMessage(
            'The attestation statement value "x5c" must be a list with at least one certificate.'
        );

        TPMAttestationStatementSupport::create($this->clock)
            ->load($attestationObject);
    }

    /**
     * @return array{AuthenticatorAttestationResponse, AttestationStatement}
     */
    private function loadFixture(): array
    {
        $response = $this->getSerializer()
            ->deserialize(self::SHA1_TPM_REGISTRATION, PublicKeyCredential::class, 'json')
            ->response;
        static::assertInstanceOf(AuthenticatorAttestationResponse::class, $response);

        return [$response, $response->attestationObject->attStmt];
    }

    /**
     * Returns the registration of the fixture where the first entry of "x5c" is replaced with the PEM text of a
     * certificate issued by the attacker followed by the genuine AIK certificate, "alg" with RS256, the extra data of
     * "certInfo" with the SHA-256 digest of the data to be signed, and "sig" with the signature of this "certInfo"
     * made with the key of the attacker.
     */
    private static function forgeRegistrationWithTwoCertificatesInOneEntry(): string
    {
        $registration = json_decode(self::SHA1_TPM_REGISTRATION, true, 512, JSON_THROW_ON_ERROR);
        $attestationObject = Decoder::create()
            ->decode(StringStream::create(
                Base64UrlSafe::decodeNoPadding($registration['response']['attestationObject'])
            ))
            ->normalize();
        $attStmt = $attestationObject['attStmt'];
        $clientDataHash = hash(
            'sha256',
            Base64UrlSafe::decodeNoPadding($registration['response']['clientDataJSON']),
            true
        );
        $certInfo = self::replaceExtraData(
            $attStmt['certInfo'],
            hash('sha256', $attestationObject['authData'] . $clientDataHash, true)
        );

        $attackerKey = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);
        $attackerCertificate = openssl_csr_sign(
            openssl_csr_new([
                'commonName' => 'Attacker',
            ], $attackerKey),
            null,
            $attackerKey,
            1
        );
        openssl_x509_export($attackerCertificate, $attackerPem);
        openssl_sign($certInfo, $signature, $attackerKey, OPENSSL_ALGO_SHA256);
        $genuinePem = '-----BEGIN CERTIFICATE-----' . PHP_EOL . chunk_split(
            base64_encode($attStmt['x5c'][0]),
            64,
            PHP_EOL
        ) . '-----END CERTIFICATE-----' . PHP_EOL;
        $twoCertificates = str_replace(
            '-----BEGIN CERTIFICATE-----',
            '-----BEGIN CERTIFICATE----- ',
            $attackerPem
        ) . $genuinePem;

        $forgedStatement = MapObject::create()
            ->add(TextStringObject::create('ver'), TextStringObject::create($attStmt['ver']))
            ->add(TextStringObject::create('alg'), NegativeIntegerObject::create(-257))
            ->add(
                TextStringObject::create('x5c'),
                ListObject::create([
                    ByteStringObject::create($twoCertificates),
                    ByteStringObject::create($attStmt['x5c'][1]),
                ])
            )
            ->add(TextStringObject::create('sig'), ByteStringObject::create($signature))
            ->add(TextStringObject::create('certInfo'), ByteStringObject::create($certInfo))
            ->add(TextStringObject::create('pubArea'), ByteStringObject::create($attStmt['pubArea']));
        $forgedObject = MapObject::create()
            ->add(TextStringObject::create('fmt'), TextStringObject::create('tpm'))
            ->add(TextStringObject::create('attStmt'), $forgedStatement)
            ->add(TextStringObject::create('authData'), ByteStringObject::create($attestationObject['authData']));
        $registration['response']['attestationObject'] = Base64UrlSafe::encodeUnpadded((string) $forgedObject);

        return json_encode($registration, JSON_THROW_ON_ERROR);
    }

    /**
     * "certInfo" is a TPMS_ATTEST structure: magic (4 bytes), type (2 bytes), qualifiedSigner and extraData (both a
     * 2-byte length followed by the bytes), then the clock information, the firmware version and the attested name,
     * kept as they are.
     */
    private static function replaceExtraData(string $certInfo, string $extraData): string
    {
        $qualifiedSignerLength = unpack('n', substr($certInfo, 6, 2))[1];
        $extraDataOffset = 8 + $qualifiedSignerLength;
        $extraDataLength = unpack('n', substr($certInfo, $extraDataOffset, 2))[1];

        return substr($certInfo, 0, $extraDataOffset)
            . pack('n', strlen($extraData))
            . $extraData
            . substr($certInfo, $extraDataOffset + 2 + $extraDataLength);
    }
}
