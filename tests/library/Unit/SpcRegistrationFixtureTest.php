<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit;

use CBOR\ByteStringObject;
use CBOR\Decoder;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\StringStream;
use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithms;
use Cose\Key\Ec2Key;
use Cose\Key\Key;
use function count;
use const JSON_THROW_ON_ERROR;
use OpenSSLAsymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use function strlen;
use Throwable;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredential;
use Webauthn\SecurePaymentConfirmation\BrowserBoundPublicKey;
use Webauthn\SecurePaymentConfirmation\BrowserBoundSignatureVerifier;
use Webauthn\Tests\SpcRegistrationFixture;

/**
 * @internal
 */
final class SpcRegistrationFixtureTest extends TestCase
{
    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function suitableSignatureAttempts(): iterable
    {
        yield 'first' => [['/w==']];
        yield 'after both encoding conditions fail individually' => [['AA==', '////', 'AAAA', '+w==']];
        yield 'last' => [[...array_fill(0, 63, 'AA=='), '/w==']];
    }

    /**
     * @param list<string> $candidates
     */
    #[Test]
    #[DataProvider('suitableSignatureAttempts')]
    public function itReturnsTheFirstQualifyingSignatureWithoutChangingTheKeyOrBytes(array $candidates): void
    {
        $key = SpcRegistrationFixture::newKey();
        $clientData = '{"challenge":"test","payment":{"browserBoundPublicKey":"test-key"}}';
        $calls = [];
        $signature = SpcRegistrationFixture::selectSignature(
            $clientData,
            $key,
            static function (string $bytes, OpenSSLAsymmetricKey $signingKey) use (&$calls, $candidates): string {
                $candidate = $candidates[count($calls)];
                $calls[] = [$bytes, $signingKey];

                return base64_decode($candidate, true);
            },
        );

        static::assertSame(array_fill(0, count($candidates), [$clientData, $key]), $calls);
        static::assertSame($candidates[array_key_last($candidates)], base64_encode($signature));
    }

    /**
     * @return iterable<string, array{?int, string, int}>
     */
    public static function failedSignatureAttempts(): iterable
    {
        yield 'first signing failure' => [1, 'Unable to sign', 1];
        yield 'signing failure after a miss' => [2, 'Unable to sign', 2];
        yield 'repeated unsuitable signature' => [null, 'after 64 attempts', 64];
    }

    #[Test]
    #[DataProvider('failedSignatureAttempts')]
    public function aSigningFailureOrExhaustionLeavesTheExistingFixtureIntact(
        ?int $failure,
        string $reason,
        int $expectedCalls,
    ): void {
        $original = self::fixtureBytes();
        $path = self::temporaryFixture($original);
        $calls = 0;
        try {
            $this->expectException(RuntimeException::class);
            $this->expectExceptionMessage($reason);
            SpcRegistrationFixture::regenerate($path, static function () use (&$calls, $failure): string|false {
                ++$calls;

                return $calls === $failure ? false : "\0";
            });
        } finally {
            try {
                static::assertSame($expectedCalls, $calls);
                static::assertSame($original, file_get_contents($path));
            } finally {
                unlink($path);
            }
        }
    }

    #[Test]
    public function theStoredFixtureContainsOnlyPublicRegistrationDataAndCanBeWritten(): void
    {
        $original = self::fixtureBytes();
        $fixture = json_decode($original, true, flags: JSON_THROW_ON_ERROR);
        $path = self::temporaryFixture('old data');
        try {
            static::assertSame(['generator', 'version', 'options', 'credential'], array_keys($fixture));
            static::assertSame('tests/generate-spc-registration.php', $fixture['generator']);
            static::assertSame(1, $fixture['version']);
            static::assertSame(['default', 'explicit'], array_keys($fixture['options']));
            static::assertStringNotContainsString('PRIVATE KEY', $original);
            $credential = $fixture['credential'];
            $parsed = SpcRegistrationFixture::serializer()->deserialize(
                json_encode($credential, JSON_THROW_ON_ERROR),
                PublicKeyCredential::class,
                'json'
            );
            $response = $parsed->response;
            static::assertInstanceOf(AuthenticatorAttestationResponse::class, $response);
            $attested = $response->attestationObject->authData->attestedCredentialData;
            static::assertNotNull($attested);
            static::assertNotNull($attested->credentialPublicKey);
            $paymentData = $response->clientDataJSON->get('payment');
            $passkey = self::publicKeyFields($attested->credentialPublicKey);
            $browserKey = self::publicKeyFields(Base64UrlSafe::decodeNoPadding($paymentData['browserBoundPublicKey']));
            static::assertNotSame($passkey, $browserKey);

            SpcRegistrationFixture::write($path, $fixture);

            static::assertSame($original, file_get_contents($path));
            static::assertSame($original, self::fixtureBytes());
        } finally {
            unlink($path);
        }
    }

    #[Test]
    public function theRecordedSignatureFailsAgainstASeparateKeyWithoutChangingClientData(): void
    {
        $fixture = json_decode(self::fixtureBytes(), true, flags: JSON_THROW_ON_ERROR);
        $credential = $fixture['credential'];
        $clientData = Base64UrlSafe::decodeNoPadding($credential['response']['clientDataJSON']);
        $data = json_decode($clientData, true, flags: JSON_THROW_ON_ERROR);
        $signature = Base64UrlSafe::decodeNoPadding(
            $credential['clientExtensionResults']['payment']['browserBoundSignature']['signature']
        );
        $verifier = new BrowserBoundSignatureVerifier(Manager::create()->add(ES256::create()));
        $verifier->verify(
            $clientData,
            Base64UrlSafe::decodeNoPadding($data['payment']['browserBoundPublicKey']),
            $signature,
        );

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('browserBoundSignature verification failed');
        $verifier->verify($clientData, SpcRegistrationFixture::coseKey(SpcRegistrationFixture::newKey()), $signature);
    }

    #[Test]
    public function aQualifyingEncodingAloneCannotReplaceTheFixture(): void
    {
        $original = self::fixtureBytes();
        $path = self::temporaryFixture($original);
        $calls = 0;
        try {
            $this->expectException(AuthenticatorResponseVerificationException::class);
            SpcRegistrationFixture::regenerate($path, static function () use (&$calls): string {
                ++$calls;

                return "\xFF";
            });
        } finally {
            try {
                static::assertSame(1, $calls);
                static::assertSame($original, file_get_contents($path));
            } finally {
                unlink($path);
            }
        }
    }

    /**
     * @return iterable<string, array{string, class-string<Throwable>, string}>
     */
    public static function fixtureEdits(): iterable
    {
        yield 'client data whitespace' => ['whitespace', AuthenticatorResponseVerificationException::class, 'verification failed'];
        yield 'corrupted signature' => ['signature', AuthenticatorResponseVerificationException::class, 'verification failed'];
        yield 'mismatched browser key' => ['key', AuthenticatorResponseVerificationException::class, 'verification failed'];
        yield 'different credential ID' => ['id', RuntimeException::class, 'authenticator data is inconsistent'];
        yield 'altered authenticator data copy' => ['authenticatorData', RuntimeException::class, 'authenticator data is inconsistent'];
        yield 'duplicate passkey and browser key' => ['duplicateKey', RuntimeException::class, 'must use distinct passkey and browser keys'];
        yield 'private browser key field' => ['privateField', RuntimeException::class, 'only public ES256 fields'];
    }

    /**
     * @param class-string<Throwable> $exception
     */
    #[Test]
    #[DataProvider('fixtureEdits')]
    public function aTamperedFixtureCannotReplaceTheExistingFile(
        string $edit,
        string $exception,
        string $reason,
    ): void {
        $original = self::fixtureBytes();
        $candidate = json_decode($original, true, flags: JSON_THROW_ON_ERROR);
        $credential = &$candidate['credential'];
        if ($edit === 'id') {
            $credential['id'] = $credential['rawId'] = Base64UrlSafe::encodeUnpadded('other id');
        } elseif ($edit === 'authenticatorData') {
            $credential['response']['authenticatorData'] = Base64UrlSafe::encodeUnpadded('other authenticator data');
        } elseif ($edit === 'duplicateKey') {
            $credential = self::replacePasskeyWithBrowserKey($credential);
        } elseif ($edit === 'signature') {
            $signature = &$credential['clientExtensionResults']['payment']['browserBoundSignature']['signature'];
            $bytes = Base64UrlSafe::decodeNoPadding($signature);
            $signature = Base64UrlSafe::encodeUnpadded("\x31" . substr($bytes, 1));
        } else {
            $clientData = &$credential['response']['clientDataJSON'];
            $bytes = Base64UrlSafe::decodeNoPadding($clientData);
            if ($edit === 'key' || $edit === 'privateField') {
                $data = json_decode($bytes, true, flags: JSON_THROW_ON_ERROR);
                $key = $edit === 'key'
                    ? SpcRegistrationFixture::coseKey(SpcRegistrationFixture::newKey())
                    : self::addPrivateField(Base64UrlSafe::decodeNoPadding($data['payment']['browserBoundPublicKey']));
                $data['payment']['browserBoundPublicKey'] = Base64UrlSafe::encodeUnpadded($key);
                $bytes = json_encode($data, JSON_THROW_ON_ERROR);
            } else {
                $bytes .= ' ';
            }
            $clientData = Base64UrlSafe::encodeUnpadded($bytes);
        }
        $path = self::temporaryFixture($original);
        try {
            $this->expectException($exception);
            $this->expectExceptionMessage($reason);
            SpcRegistrationFixture::write($path, $candidate);
        } finally {
            try {
                static::assertSame($original, file_get_contents($path));
            } finally {
                unlink($path);
            }
        }
    }

    private static function fixtureBytes(): string
    {
        $original = file_get_contents(SpcRegistrationFixture::PATH);
        static::assertIsString($original);

        return $original;
    }

    /**
     * @param array<string, mixed> $credential
     * @return array<string, mixed>
     */
    private static function replacePasskeyWithBrowserKey(array $credential): array
    {
        $parsed = SpcRegistrationFixture::serializer()->deserialize(
            json_encode($credential, JSON_THROW_ON_ERROR),
            PublicKeyCredential::class,
            'json'
        );
        $response = $parsed->response;
        static::assertInstanceOf(AuthenticatorAttestationResponse::class, $response);
        $authData = $response->attestationObject->authData;
        $oldKey = $authData->attestedCredentialData?->credentialPublicKey;
        static::assertNotNull($oldKey);
        $payment = $response->clientDataJSON->get('payment');
        $newKey = Base64UrlSafe::decodeNoPadding($payment['browserBoundPublicKey']);
        $bytes = substr($authData->authData, 0, -strlen($oldKey)) . $newKey;
        $pem = Ec2Key::create(BrowserBoundPublicKey::create($newKey)->coseKey()->getData())->asPEM();
        $spki = str_replace(['-----BEGIN PUBLIC KEY-----', '-----END PUBLIC KEY-----', "\r", "\n"], '', $pem);
        $credential['response']['publicKey'] = rtrim(strtr($spki, '+/', '-_'), '=');
        $credential['response']['authenticatorData'] = Base64UrlSafe::encodeUnpadded($bytes);
        $credential['response']['attestationObject'] = Base64UrlSafe::encodeUnpadded(SpcRegistrationFixture::noneAttestation($bytes));

        return $credential;
    }

    /**
     * @return array<int, mixed>
     */
    private static function publicKeyFields(string $encoded): array
    {
        $map = Decoder::create()->decode(new StringStream($encoded));
        static::assertInstanceOf(MapObject::class, $map);
        $fields = $map->normalize();
        static::assertSame([Key::TYPE, Key::ALG, Ec2Key::DATA_CURVE, Ec2Key::DATA_X, Ec2Key::DATA_Y], array_keys($fields));
        static::assertSame((string) Key::TYPE_EC2, $fields[Key::TYPE]);
        static::assertSame((string) Algorithms::COSE_ALGORITHM_ES256, $fields[Key::ALG]);
        static::assertSame((string) Ec2Key::CURVE_P256, $fields[Ec2Key::DATA_CURVE]);
        static::assertSame(32, strlen($fields[Ec2Key::DATA_X]));
        static::assertSame(32, strlen($fields[Ec2Key::DATA_Y]));

        return $fields;
    }

    private static function addPrivateField(string $encoded): string
    {
        $map = Decoder::create()->decode(new StringStream($encoded));
        static::assertInstanceOf(MapObject::class, $map);

        return (string) $map->add(
            NegativeIntegerObject::create(Ec2Key::DATA_D),
            ByteStringObject::create(str_repeat("\x01", 32)),
        );
    }

    private static function temporaryFixture(string $content): string
    {
        $path = tempnam(sys_get_temp_dir(), 'spc-registration-');
        static::assertIsString($path);
        static::assertSame(strlen($content), file_put_contents($path, $content));

        return $path;
    }
}
