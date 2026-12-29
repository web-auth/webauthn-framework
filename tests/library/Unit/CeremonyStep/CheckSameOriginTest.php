<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\CeremonyStep;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Uid\Uuid;
use Webauthn\CeremonyStep\CheckSameOrigin;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\Tests\AbstractTestCase;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * Without allowed origins, 6.0.0 only accepts an HTTPS origin whose host is the host of the request and belongs to the
 * Relying Party ID. The port is not
 * compared: the verifiers receive the host of the request without its port.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1021
 * @internal
 */
final class CheckSameOriginTest extends AbstractTestCase
{
    private const ATTESTATION_OBJECT = 'o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEgwRgIhAIVT1JJcjJlU4xyiEWB1DO3OqMLJdC62t8es-JvwbDTgAiEA4E9bIHL-bq4_r09qUBDcm-qCqz0a7NP42K_fSj1YoqBjeDVjglkCkjCCAo4wggI0oAMCAQICAQEwCgYIKoZIzj0EAwIwga8xJjAkBgNVBAMMHUZJRE8yIElOVEVSTUVESUFURSBwcmltZTI1NnYxMTEwLwYJKoZIhvcNAQkBFiJjb25mb3JtYW5jZS10b29sc0BmaWRvYWxsaWFuY2Uub3JnMRYwFAYDVQQKDA1GSURPIEFsbGlhbmNlMQwwCgYDVQQLDANDV0cxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJNWTESMBAGA1UEBwwJV2FrZWZpZWxkMB4XDTE4MDUyMzE0Mzc0MVoXDTI4MDUyMDE0Mzc0MVowgcIxIzAhBgNVBAMMGkZJRE8yIEJBVENIIEtFWSBwcmltZTI1NnYxMTEwLwYJKoZIhvcNAQkBFiJjb25mb3JtYW5jZS10b29sc0BmaWRvYWxsaWFuY2Uub3JnMRYwFAYDVQQKDA1GSURPIEFsbGlhbmNlMSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMQswCQYDVQQGEwJVUzELMAkGA1UECAwCTVkxEjAQBgNVBAcMCVdha2VmaWVsZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLrZYqzxrVIvmvsKDJIcF9vrOpmT0KSjZmO-xPXL8hr7gGRpZRxRkYP0fJEPzCo0ZTK3D-vHFtsdDgG9V24pSGSjLDAqMAkGA1UdEwQCMAAwHQYDVR0OBBYEFEpU5QbSkURPbQ8zXdb9x0ZsuV9UMAoGCCqGSM49BAMCA0gAMEUCIQC5Wza0c32jrBDTDb7165XlBCdCWkSVfzvhhqHTfyfqRQIgTQuswDhApHwqT_X6W8aYccqenKb9HKF8DNaRhHM3KXhZBDUwggQxMIICGaADAgECAgECMA0GCSqGSIb3DQEBCwUAMIGhMRgwFgYDVQQDDA9GSURPMiBURVNUIFJPT1QxMTAvBgkqhkiG9w0BCQEWImNvbmZvcm1hbmNlLXRvb2xzQGZpZG9hbGxpYW5jZS5vcmcxFjAUBgNVBAoMDUZJRE8gQWxsaWFuY2UxDDAKBgNVBAsMA0NXRzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAk1ZMRIwEAYDVQQHDAlXYWtlZmllbGQwHhcNMTgwNzIzMTQyOTA3WhcNNDUxMjA4MTQyOTA3WjCBrzEmMCQGA1UEAwwdRklETzIgSU5URVJNRURJQVRFIHByaW1lMjU2djExMTAvBgkqhkiG9w0BCQEWImNvbmZvcm1hbmNlLXRvb2xzQGZpZG9hbGxpYW5jZS5vcmcxFjAUBgNVBAoMDUZJRE8gQWxsaWFuY2UxDDAKBgNVBAsMA0NXRzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAk1ZMRIwEAYDVQQHDAlXYWtlZmllbGQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATcQR3fVW1_TXOMqXUUelVx9GMAKSPWb7R7XpeHIHBZBQ7JzoepbzRXitTdCLTCfNXpLE1G6JRcstPmX9tLSXnzoy8wLTAMBgNVHRMEBTADAQH_MB0GA1UdDgQWBBRnwRmSkFv1XQDB1iEOjC12IZJHwDANBgkqhkiG9w0BAQsFAAOCAgEAC5gup7NUuwcndifv5dwlZ6GISPTEciQdMxmNo9nE9BRAO2btQ0DdJdifA8GnQQd29dIgk8U48WucY4qzuvRZaK6z6AIrU2bAUlJrKnlTZvjdiM3oiTY9WTiB9eyfmK_ZgEv7W9DEFW7vrh32-pjSNF1VyxuMEpna1X6syqtNDVG-w0YLjdkXi0ciuRJy0Q9A90vmMKgAxgnRfCol5aQUlHpZMTiK-8OCp8sSoq05QN39iy34u4AeKGUWeuKjYEwNsgKgn-v1-A1dbUw2cWYg53Oi5m_DQLlt-Ws1hokuwXxCekaBvieB9nu13fYXv7SkgwuWPNwyFPlQkWpIPgb9eZME3knUiJ2EAS1UE7kraWNg3cQO2v6tY24-5-FmEyuWinGChrHswT0sYtmhQGlWa0bCV9fELL69bCO64RiWoenLsiX15hmmC7-ZbF9D1VHj1BHR9eioAZUVonEiDJSZHtVxXlmU3jQBhrEPztF5Rn670dzq_E4HLPfzbrKW-L2F2i-WEWF7cticNVBBLXUHsFAvGYMqv7DE0zDGaZ7L-jXIjSCiE2IjixChMYw_aFYwmx0N6yuXeJDYu8fCSXOKTPR6ZRsLCQ38tXFSQRyn1T5Fgvxds7Q2sxgtVXCNy8FMoof27gjMu5i4pAt2ldXEOx1zI2P-Nv6GFxY2U_BtXINoYXV0aERhdGFYpJYE6oKCTpikraFLRGLQ1zqOxGkTDakbGTB0WSKfdKNZQQAAABuA9T0ehS5D7bs_0C8TIuWvACDXZDXKQWxFZxRs7_LbejdyKaT0GfesVqFooQBQfIyOuKUBAgMmIAEhWCCR3V4iMssbPhNCS1rk4wtdZKaqX9L5e3DwGUJKi0OBgCJYIKBBtvFMQHD3m-EgmcQOXmQhctxiyh68RT1QmNq_xWm4';

    #[Test]
    #[DataProvider('acceptedOrigins')]
    public function anHttpsOriginOnTheHostOfTheRequestIsAccepted(string $origin, string $host): void
    {
        $credential = $this->credentialFrom($origin);

        (new CheckSameOrigin())->process(
            self::credentialRecord(),
            $credential->response,
            $this->optionsFor('spomky-labs.com'),
            null,
            $host
        );

        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function acceptedOrigins(): iterable
    {
        yield 'same host' => ['https://webauthn.spomky-labs.com', 'webauthn.spomky-labs.com'];
        yield 'same host, other case' => ['https://WebAuthn.Spomky-Labs.com', 'webauthn.spomky-labs.com'];
        yield 'same host, request host in another case' => ['https://webauthn.spomky-labs.com', 'WebAuthn.Spomky-Labs.com'];
        yield 'host equal to the RP ID' => ['https://spomky-labs.com', 'spomky-labs.com'];
        yield 'same host, explicit port' => ['https://webauthn.spomky-labs.com:8443', 'webauthn.spomky-labs.com'];
    }

    #[Test]
    #[DataProvider('refusedOrigins')]
    public function anyOtherOriginIsRefused(string $origin, string $host, string $message): void
    {
        $credential = $this->credentialFrom($origin);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage($message);

        (new CheckSameOrigin())->process(
            self::credentialRecord(),
            $credential->response,
            $this->optionsFor('spomky-labs.com'),
            null,
            $host
        );
    }

    #[Test]
    #[DataProvider('relyingPartyIdsOfTheRequest')]
    public function theRelyingPartyIdIsComparedWhateverItsCaseAndDefaultsToTheHostOfTheRequest(?string $rpId): void
    {
        $credential = $this->credentialFrom('https://webauthn.spomky-labs.com');

        (new CheckSameOrigin())->process(
            self::credentialRecord(),
            $credential->response,
            $this->optionsFor($rpId),
            null,
            'webauthn.spomky-labs.com'
        );

        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function relyingPartyIdsOfTheRequest(): iterable
    {
        yield 'RP ID in another case' => ['Spomky-Labs.com'];
        yield 'no RP ID' => [null];
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function refusedOrigins(): iterable
    {
        yield 'subdomain of the host' => [
            'https://webauthn.spomky-labs.com',
            'spomky-labs.com',
            'Invalid origin. Without allowed origins, only an HTTPS origin on the host of the request ("spomky-labs.com") is accepted.',
        ];
        yield 'parent domain of the host' => [
            'https://spomky-labs.com',
            'webauthn.spomky-labs.com',
            'Invalid origin. Without allowed origins, only an HTTPS origin on the host of the request ("webauthn.spomky-labs.com") is accepted.',
        ];
        yield 'other host' => [
            'https://spomky-labs.com.example.com',
            'spomky-labs.com',
            'Invalid origin. Without allowed origins, only an HTTPS origin on the host of the request ("spomky-labs.com") is accepted.',
        ];
        yield 'plain HTTP on the host' => [
            'http://webauthn.spomky-labs.com',
            'webauthn.spomky-labs.com',
            'Invalid scheme. HTTPS required.',
        ];
        yield 'host of the request outside the RP ID' => [
            'https://partner.example.net',
            'partner.example.net',
            'Invalid origin. Without allowed origins, the host of the origin must be the Relying Party ID ("spomky-labs.com") or one of its subdomains.',
        ];
        yield 'host of the request ending with the RP ID but not one of its subdomains' => [
            'https://evil-spomky-labs.com',
            'evil-spomky-labs.com',
            'Invalid origin. Without allowed origins, the host of the origin must be the Relying Party ID ("spomky-labs.com") or one of its subdomains.',
        ];
        yield 'facet of a native application' => [
            'android:apk-key-hash:pNiP5iKyQ8JwgGOaKA1zGPLAPI9IqzUyUH5FcY3CmGs',
            'webauthn.spomky-labs.com',
            'Invalid origin. Unable to parse the origin.',
        ];
    }

    private function credentialFrom(string $origin): PublicKeyCredential
    {
        $clientDataJSON = json_encode([
            'type' => 'webauthn.create',
            'challenge' => '8hPZ5agbQx6bCw_X9c75JyE3DP1PAvW1wv3WknpqBhc',
            'origin' => $origin,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $json = json_encode([
            'id' => '12Q1ykFsRWcUbO_y23o3cimk9Bn3rFahaKEAUHyMjrg',
            'rawId' => '12Q1ykFsRWcUbO_y23o3cimk9Bn3rFahaKEAUHyMjrg',
            'type' => 'public-key',
            'response' => [
                'attestationObject' => self::ATTESTATION_OBJECT,
                'clientDataJSON' => Base64UrlSafe::encodeUnpadded($clientDataJSON),
            ],
        ], JSON_THROW_ON_ERROR);

        return $this->getSerializer()
            ->deserialize($json, PublicKeyCredential::class, 'json');
    }

    private function optionsFor(?string $rpId): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(
            Base64UrlSafe::decodeNoPadding('8hPZ5agbQx6bCw_X9c75JyE3DP1PAvW1wv3WknpqBhc'),
            $rpId
        );
    }

    private static function credentialRecord(): CredentialRecord
    {
        return CredentialRecord::create(
            '12Q1ykFsRWcUbO_y23o3cimk9Bn3rFahaKEAUHyMjrg',
            'public-key',
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            'public key',
            'user handle',
            0
        );
    }
}
