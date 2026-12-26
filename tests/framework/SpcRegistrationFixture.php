<?php

declare(strict_types=1);

namespace Webauthn\Tests;

use function array_reverse;
use CBOR\ByteStringObject;
use CBOR\MapItem;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use function chr;
use Closure;
use Cose\Algorithms;
use Cose\Key\Ec2Key;
use Cose\Key\Key;
use function count;
use function dirname;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const OPENSSL_ALGO_SHA256;
use const OPENSSL_KEYTYPE_EC;
use OpenSSLAsymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use RuntimeException;
use const STR_PAD_LEFT;
use function strlen;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorData;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\BrowserBoundPublicKey;

final class SpcRegistrationFixture
{
    public const PATH = __DIR__ . '/../fixtures/spc/registration-with-bbk.json';

    private const GENERATOR = 'tests/generate-spc-registration.php';

    private const VERSION = 1;

    private const RP_ID = 'localhost';

    private const SIGNING_ATTEMPTS = 64;

    public static function serializer(): SerializerInterface
    {
        return (new WebauthnSerializerFactory(AttestationStatementSupportManager::create()))->create();
    }

    public static function creationOptions(
        string $challenge,
        string $userHandle,
        bool $explicitPreferences,
    ): PublicKeyCredentialCreationOptions {
        $algorithm = PublicKeyCredentialParameters::createPk(Algorithms::COSE_ALGORITHM_ES256);

        return PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('Test RP', self::RP_ID),
            PublicKeyCredentialUserEntity::create('example', $userHandle, 'Example User'),
            $challenge,
            [$algorithm],
            authenticatorSelection: AuthenticatorSelectionCriteria::create('platform', 'required', 'required'),
            attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            extensions: AuthenticationExtensions::create([
                PaymentExtension::register($explicitPreferences ? [$algorithm] : null),
            ]),
        );
    }

    /**
     * @param null|Closure(string, OpenSSLAsymmetricKey): (string|false) $signer
     * @return array<string, mixed>
     */
    public static function create(?Closure $signer = null): array
    {
        $passkey = self::newKey();
        $browserKey = self::newKey();
        $credentialId = random_bytes(16);
        $challenge = random_bytes(32);
        $userHandle = random_bytes(32);
        $clientData = json_encode([
            'type' => 'webauthn.create',
            'challenge' => Base64UrlSafe::encodeUnpadded($challenge),
            'origin' => 'https://' . self::RP_ID,
            'crossOrigin' => false,
            'payment' => [
                'browserBoundPublicKey' => Base64UrlSafe::encodeUnpadded(self::coseKey($browserKey)),
            ],
        ], JSON_THROW_ON_ERROR);
        $signature = self::selectSignature($clientData, $browserKey, $signer ?? self::sign(...));
        $authData = hash('sha256', self::RP_ID, true)
            . chr(AuthenticatorData::FLAG_UP | AuthenticatorData::FLAG_UV | AuthenticatorData::FLAG_AT)
            . pack('N', 0)
            . str_repeat("\0", 16)
            . pack('n', strlen($credentialId)) . $credentialId
            . self::coseKey($passkey);
        $id = Base64UrlSafe::encodeUnpadded($credentialId);
        $serializer = self::serializer();
        $options = [];
        foreach ([
            'default' => false,
            'explicit' => true,
        ] as $variant => $explicit) {
            $options[$variant] = json_decode(
                $serializer->serialize(self::creationOptions($challenge, $userHandle, $explicit), 'json'),
                true,
                flags: JSON_THROW_ON_ERROR
            );
        }

        return [
            'generator' => self::GENERATOR,
            'version' => self::VERSION,
            'options' => $options,
            'credential' => [
                'id' => $id,
                'rawId' => $id,
                'type' => PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                'authenticatorAttachment' => 'platform',
                'response' => [
                    'clientDataJSON' => Base64UrlSafe::encodeUnpadded($clientData),
                    'attestationObject' => Base64UrlSafe::encodeUnpadded(self::noneAttestation($authData)),
                    'authenticatorData' => Base64UrlSafe::encodeUnpadded($authData),
                    'transports' => ['internal'],
                    'publicKeyAlgorithm' => Algorithms::COSE_ALGORITHM_ES256,
                    'publicKey' => self::encodePublicKey(self::keyDetails($passkey)['key']),
                ],
                'clientExtensionResults' => [
                    'payment' => [
                        'browserBoundSignature' => [
                            'signature' => Base64UrlSafe::encodeUnpadded($signature),
                        ],
                    ],
                ],
            ],
        ];
    }

    /**
     * @param Closure(string, OpenSSLAsymmetricKey): (string|false) $signer
     */
    public static function selectSignature(string $clientData, OpenSSLAsymmetricKey $key, Closure $signer): string
    {
        for ($attempt = 0; $attempt < self::SIGNING_ATTEMPTS; ++$attempt) {
            $signature = $signer($clientData, $key);
            if ($signature === false) {
                throw new RuntimeException('Unable to sign SPC registration client data.');
            }
            if (self::meetsEncodingRequirements($signature)) {
                return $signature;
            }
        }

        throw new RuntimeException('No SPC signature met the encoding requirements after 64 attempts.');
    }

    /**
     * @param array<string, mixed> $fixture
     */
    public static function verify(array $fixture): void
    {
        if ($fixture['generator'] !== self::GENERATOR || $fixture['version'] !== self::VERSION) {
            throw new RuntimeException('Unexpected SPC fixture metadata.');
        }
        $data = $fixture['credential'];
        $signature = Base64UrlSafe::decodeNoPadding($data['clientExtensionResults']['payment']['browserBoundSignature']['signature']);
        if (! self::meetsEncodingRequirements($signature)) {
            throw new RuntimeException('The SPC fixture signature must require base64 padding and a standard-only character.');
        }
        $serializer = self::serializer();
        $credential = $serializer->deserialize(json_encode($data, JSON_THROW_ON_ERROR), PublicKeyCredential::class, 'json');
        $response = $credential->response;
        if (! $response instanceof AuthenticatorAttestationResponse) {
            throw new RuntimeException('The SPC fixture must contain an attestation response.');
        }
        $authData = $response->attestationObject->authData;
        $attested = $authData->attestedCredentialData;
        if ($response->attestationObject->attStmt->fmt !== 'none'
            || $data['authenticatorAttachment'] !== 'platform'
            || $data['response']['transports'] !== ['internal']
            || $attested === null || $attested->credentialId !== $credential->rawId
            || $authData->authData !== Base64UrlSafe::decodeNoPadding($data['response']['authenticatorData'])
            || ! $authData->isUserPresent() || ! $authData->isUserVerified()
        ) {
            throw new RuntimeException('The SPC fixture authenticator data is inconsistent.');
        }
        $passkey = self::fixturePublicKey($attested->credentialPublicKey ?? '');
        $passkeySpki = self::encodePublicKey($passkey->asPEM());
        if ($data['response']['publicKey'] !== $passkeySpki
            || $data['response']['publicKeyAlgorithm'] !== $passkey->alg()
        ) {
            throw new RuntimeException('The SPC fixture public key disagrees with the attested credential.');
        }
        $payment = $response->clientDataJSON->get('payment');
        $browserKey = self::fixturePublicKey(Base64UrlSafe::decodeNoPadding($payment['browserBoundPublicKey']));
        if ($passkeySpki === self::encodePublicKey($browserKey->asPEM())) {
            throw new RuntimeException('The SPC fixture must use distinct passkey and browser keys.');
        }

        $validator = AuthenticatorAttestationResponseValidator::create((new CeremonyStepManagerFactory())->creationCeremony());
        foreach ([
            'default' => false,
            'explicit' => true,
        ] as $variant => $explicit) {
            $options = $fixture['options'][$variant];
            if ($options['user']['id'] !== $fixture['options']['default']['user']['id']) {
                throw new RuntimeException('The SPC fixture options must share a user handle.');
            }
            $issued = self::creationOptions(
                Base64UrlSafe::decodeNoPadding($options['challenge']),
                Base64UrlSafe::decodeNoPadding($options['user']['id']),
                $explicit,
            );
            $wireOptions = json_decode($serializer->serialize($issued, 'json'), true, flags: JSON_THROW_ON_ERROR);
            if ($options !== $wireOptions) {
                throw new RuntimeException('The SPC fixture options disagree with the issued options.');
            }
            $validator->check($response, $issued, self::RP_ID);
        }
    }

    /**
     * @param null|Closure(string, OpenSSLAsymmetricKey): (string|false) $signer
     */
    public static function regenerate(string $path = self::PATH, ?Closure $signer = null): void
    {
        self::write($path, self::create($signer));
    }

    /**
     * @param array<string, mixed> $candidate
     */
    public static function write(string $path, array $candidate): void
    {
        self::verify($candidate);
        $json = json_encode($candidate, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
        $temporary = tempnam(dirname($path), '.registration-');
        if ($temporary === false) {
            throw new RuntimeException('Unable to create a temporary SPC fixture.');
        }
        try {
            if (file_put_contents($temporary, $json) !== strlen($json) || ! chmod($temporary, 0644)
                || ! rename($temporary, $path)
            ) {
                throw new RuntimeException('Unable to replace the SPC registration fixture.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    public static function newKey(): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        if ($key === false) {
            throw new RuntimeException('Unable to generate a P-256 fixture key.');
        }

        return $key;
    }

    public static function sign(string $data, OpenSSLAsymmetricKey $key): string
    {
        $signature = '';
        if (! openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Unable to sign fixture data.');
        }

        return $signature;
    }

    public static function coseKey(OpenSSLAsymmetricKey $key, bool $withAlgorithm = true, bool $canonical = true): string
    {
        $details = self::keyDetails($key);
        $items = [
            MapItem::create(UnsignedIntegerObject::create(Key::TYPE), UnsignedIntegerObject::create(Key::TYPE_EC2)),
        ];
        if ($withAlgorithm) {
            $items[] = MapItem::create(
                UnsignedIntegerObject::create(Key::ALG),
                NegativeIntegerObject::create(Algorithms::COSE_ALGORITHM_ES256)
            );
            if (! $canonical) {
                $items = array_reverse($items);
            }
        }
        $items[] = MapItem::create(
            NegativeIntegerObject::create(Ec2Key::DATA_CURVE),
            UnsignedIntegerObject::create(Ec2Key::CURVE_P256)
        );
        $items[] = MapItem::create(
            NegativeIntegerObject::create(Ec2Key::DATA_X),
            ByteStringObject::create(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT))
        );
        $items[] = MapItem::create(
            NegativeIntegerObject::create(Ec2Key::DATA_Y),
            ByteStringObject::create(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT))
        );

        return (string) MapObject::create($items);
    }

    public static function noneAttestation(string $authData): string
    {
        return (string) MapObject::create([
            MapItem::create(TextStringObject::create('fmt'), TextStringObject::create('none')),
            MapItem::create(TextStringObject::create('attStmt'), MapObject::create()),
            MapItem::create(TextStringObject::create('authData'), ByteStringObject::create($authData)),
        ]);
    }

    private static function fixturePublicKey(string $cose): Ec2Key
    {
        $key = BrowserBoundPublicKey::create($cose)->coseKey();
        $fields = [Key::TYPE, Key::ALG, Ec2Key::DATA_CURVE, Ec2Key::DATA_X, Ec2Key::DATA_Y];
        $labels = array_keys($key->getData());
        if (! $key instanceof Ec2Key || count($labels) !== count($fields) || array_diff($fields, $labels) !== []
            || $key->curveId() !== Ec2Key::CURVE_P256 || $key->alg() !== Algorithms::COSE_ALGORITHM_ES256
        ) {
            throw new RuntimeException('The SPC fixture keys must contain only public ES256 fields.');
        }

        return $key;
    }

    /**
     * @return array{key: string, ec: array{x: string, y: string}}
     */
    private static function keyDetails(OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ! isset($details['ec']['x'], $details['ec']['y'])) {
            throw new RuntimeException('Unable to read the P-256 fixture key.');
        }

        return $details;
    }

    private static function encodePublicKey(string $pem): string
    {
        $base64 = str_replace(['-----BEGIN PUBLIC KEY-----', '-----END PUBLIC KEY-----', "\r", "\n"], '', $pem);

        return rtrim(strtr($base64, '+/', '-_'), '=');
    }

    private static function meetsEncodingRequirements(string $signature): bool
    {
        $base64 = base64_encode($signature);

        return str_ends_with($base64, '=') && strpbrk($base64, '+/') !== false;
    }
}
