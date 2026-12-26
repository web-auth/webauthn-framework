<?php

declare(strict_types=1);

namespace Webauthn\Tests;

use CBOR\ByteStringObject;
use CBOR\ListObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use function chr;
use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use OpenSSLAsymmetricKey;
use ParagonIE\ConstantTime\Base64UrlSafe;
use function strlen;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Uid\Uuid;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\CompoundAttestationStatementSupport;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorData;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcPaymentInput;
use Webauthn\TrustPath\EmptyTrustPath;

final readonly class SpcCeremonyFixture
{
    public const RP_ID = 'payment.example.test';

    public const ORIGIN = 'https://' . self::RP_ID;

    public const MERCHANT = 'https://merchant.example.test';

    public const CLOCK = '2026-01-01T12:00:00Z';

    public const EXPIRY = 1767268860;

    public const ICON = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';

    public string $challenge;

    public string $credentialId;

    public string $handle;

    private OpenSSLAsymmetricKey $passkey;

    private OpenSSLAsymmetricKey $browserKey;

    public function __construct(?string $credentialId = null, ?string $handle = null)
    {
        $this->challenge = random_bytes(32);
        $this->credentialId = $credentialId ?? random_bytes(32);
        $this->handle = $handle ?? random_bytes(64);
        $this->passkey = SpcRegistrationFixture::newKey();
        $this->browserKey = SpcRegistrationFixture::newKey();
    }

    public static function attestationSupport(
        ?CompoundAttestationStatementSupport $compound = null,
    ): AttestationStatementSupportManager {
        return new AttestationStatementSupportManager([
            new NoneAttestationStatementSupport(),
            PackedAttestationStatementSupport::create(Manager::create()->add(ES256::create())),
            $compound ?? new CompoundAttestationStatementSupport(),
        ]);
    }

    public static function serializer(): SerializerInterface
    {
        return (new WebauthnSerializerFactory(self::attestationSupport()))->create();
    }

    public static function context(
        string $origin = self::ORIGIN,
        ?string $top = null,
        bool $cross = false,
    ): SpcContext {
        return new SpcContext($origin, $top ?? $origin, $cross, self::EXPIRY);
    }

    /**
     * The Relying Party ID goes in position: in 5.x, CredentialRecord::create() reads it with func_get_arg() and has
     * no parameter to name. 6.0 declares it.
     */
    public function record(): CredentialRecord
    {
        return CredentialRecord::create(
            $this->credentialId,
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            ['internal'],
            'none',
            new EmptyTrustPath(),
            Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            SpcRegistrationFixture::coseKey($this->passkey),
            $this->handle,
            1,
            null,
            null,
            null,
            null,
            self::RP_ID,
        );
    }

    public function registrationOptions(
        ?string $mediation = null,
        ?string $rpId = self::RP_ID,
        array $excluded = [],
    ): PublicKeyCredentialCreationOptions {
        return new PublicKeyCredentialCreationOptions(
            new PublicKeyCredentialRpEntity('SPC test RP', $rpId),
            new PublicKeyCredentialUserEntity('Test name', $this->handle, 'Test display name'),
            $this->challenge,
            [PublicKeyCredentialParameters::createPk(-7)],
            new AuthenticatorSelectionCriteria('platform', 'required', 'preferred'),
            excludeCredentials: $excluded,
            extensions: AuthenticationExtensions::create([PaymentExtension::register()]),
            mediation: $mediation,
        );
    }

    public function paymentOptions(
        SpcContext $context,
        array $changes = [],
        array $extraExtensions = [],
    ): PublicKeyCredentialRequestOptions {
        return new PublicKeyCredentialRequestOptions(
            $this->challenge,
            self::RP_ID,
            [$this->record()->getPublicKeyCredentialDescriptor()],
            'required',
            extensions: AuthenticationExtensions::create([
                SpcPaymentInput::fromArray(array_replace(self::terms($context), $changes))->toExtension(),
                ...$extraExtensions,
            ]),
        );
    }

    public static function terms(SpcContext $context): array
    {
        return [
            'rpId' => self::RP_ID,
            'topOrigin' => $context->topOrigin,
            'payeeName' => 'Example Café',
            'total' => [
                'currency' => 'USD',
                'value' => '12.30',
            ],
            'instrument' => [
                'displayName' => 'Example card',
                'icon' => self::ICON,
            ],
        ];
    }

    /**
     * @param list<'none'|'packed'|'invalid packed'>|null $compoundStatements
     */
    public function registration(
        SpcContext $context,
        ?bool $withPayment = true,
        bool $withProof = false,
        int $flags = AuthenticatorData::FLAG_UP | AuthenticatorData::FLAG_UV,
        array $clientChanges = [],
        string $rpId = self::RP_ID,
        bool $bom = false,
        bool $withAttestation = true,
        ?array $compoundStatements = null,
        string $aaguid = '00000000-0000-0000-0000-000000000000',
        bool $canonicalBrowserKey = true,
    ): array {
        $fields = $this->clientData($context, 'webauthn.create');
        if ($withPayment !== null) {
            $fields['payment'] = $withPayment ? (object) [] : [];
        }
        [$clientData, $extensions] = $this->encodeClientData(
            array_replace($fields, $clientChanges),
            $withProof,
            $bom,
            $canonicalBrowserKey,
        );
        $authData = $this->authenticatorData($rpId, $flags | AuthenticatorData::FLAG_AT, 0)
            . Uuid::fromString($aaguid)->toBinary()
            . pack('n', strlen($this->credentialId))
            . $this->credentialId
            . SpcRegistrationFixture::coseKey($this->passkey);
        $attestation = match (true) {
            $compoundStatements !== null => self::attestation(
                'compound',
                $this->compoundStatements($compoundStatements, $authData, $clientData),
                $authData,
            ),
            $withAttestation => self::attestation('packed', $this->packedStatement($authData, $clientData), $authData),
            default => SpcRegistrationFixture::noneAttestation($authData),
        };

        return $this->envelope([
            'clientDataJSON' => Base64UrlSafe::encodeUnpadded($clientData),
            'attestationObject' => Base64UrlSafe::encodeUnpadded($attestation),
            'transports' => ['internal'],
        ], $extensions);
    }

    /**
     * @param list<'none'|'packed'|'invalid packed'> $formats
     */
    private function compoundStatements(array $formats, string $authData, string $clientData): ListObject
    {
        $statements = ListObject::create();
        foreach ($formats as $format) {
            $statement = match ($format) {
                'none' => MapObject::create(),
                'packed' => $this->packedStatement($authData, $clientData),
                'invalid packed' => $this->packedStatement($authData, 'different client data'),
            };
            $statements->add(MapObject::create()
                ->add(TextStringObject::create('fmt'), TextStringObject::create($format === 'none' ? 'none' : 'packed'))
                ->add(TextStringObject::create('attStmt'), $statement));
        }

        return $statements;
    }

    private function packedStatement(string $authData, string $clientData): MapObject
    {
        return MapObject::create()
            ->add(TextStringObject::create('alg'), NegativeIntegerObject::create(-7))
            ->add(TextStringObject::create('sig'), ByteStringObject::create(
                SpcRegistrationFixture::sign($authData . hash('sha256', $clientData, true), $this->passkey)
            ));
    }

    private static function attestation(string $format, ListObject|MapObject $statement, string $authData): string
    {
        return (string) MapObject::create()
            ->add(TextStringObject::create('fmt'), TextStringObject::create($format))
            ->add(TextStringObject::create('authData'), ByteStringObject::create($authData))
            ->add(TextStringObject::create('attStmt'), $statement);
    }

    public function payment(
        SpcContext $context,
        ?array $terms = null,
        bool $withProof = false,
        int $flags = AuthenticatorData::FLAG_UP | AuthenticatorData::FLAG_UV,
        int $counter = 2,
        array $clientChanges = [],
        string $rpId = self::RP_ID,
        bool $bom = false,
        ?string $extensions = null,
        bool $canonicalBrowserKey = true,
    ): array {
        $terms ??= self::terms($context);
        $fields = $this->clientData($context, 'payment.get') + [
            'payment' => $terms,
        ];
        [$clientData, $clientExtensions] = $this->encodeClientData(
            array_replace($fields, $clientChanges),
            $withProof,
            $bom,
            $canonicalBrowserKey,
        );
        $authData = $this->authenticatorData($rpId, $flags, $counter) . ($extensions ?? '');

        return $this->envelope([
            'clientDataJSON' => Base64UrlSafe::encodeUnpadded($clientData),
            'authenticatorData' => Base64UrlSafe::encodeUnpadded($authData),
            'signature' => Base64UrlSafe::encodeUnpadded(
                SpcRegistrationFixture::sign($authData . hash('sha256', $clientData, true), $this->passkey)
            ),
            'userHandle' => Base64UrlSafe::encodeUnpadded($this->handle),
        ], $clientExtensions);
    }

    private function clientData(SpcContext $context, string $type): array
    {
        $fields = [
            'origin' => $context->origin,
            'challenge' => Base64UrlSafe::encodeUnpadded($this->challenge),
            'crossOrigin' => $context->crossOrigin,
            'type' => $type,
        ];
        if ($context->crossOrigin) {
            $fields['topOrigin'] = $context->topOrigin;
        }

        return $fields;
    }

    private function encodeClientData(array $fields, bool $withProof, bool $bom, bool $canonicalBrowserKey): array
    {
        if ($withProof) {
            $fields['payment'] = (array) ($fields['payment'] ?? []);
            $fields['payment']['browserBoundPublicKey'] = Base64UrlSafe::encodeUnpadded(
                SpcRegistrationFixture::coseKey($this->browserKey, canonical: $canonicalBrowserKey)
            );
        }
        $bytes = ($bom ? "\xEF\xBB\xBF" : '') . json_encode($fields, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
        $extensions = $withProof
            ? [
                'payment' => [
                    'browserBoundSignature' => [
                        'signature' => Base64UrlSafe::encodeUnpadded(
                            SpcRegistrationFixture::sign($bytes, $this->browserKey)
                        ),
                    ],
                ],
            ]
            : (object) [];

        return [$bytes, $extensions];
    }

    private function authenticatorData(string $rpId, int $flags, int $counter): string
    {
        return hash('sha256', $rpId, true) . chr($flags) . pack('N', $counter);
    }

    private function envelope(array $response, array|object $extensions): array
    {
        $id = Base64UrlSafe::encodeUnpadded($this->credentialId);

        return [
            'id' => $id,
            'rawId' => $id,
            'type' => PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            'response' => $response,
            'clientExtensionResults' => $extensions,
            'authenticatorAttachment' => 'platform',
        ];
    }
}
