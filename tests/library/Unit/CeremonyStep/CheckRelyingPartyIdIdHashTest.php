<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\CeremonyStep;

use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorData;
use Webauthn\CeremonyStep\CheckRelyingPartyIdIdHash;
use Webauthn\CollectedClientData;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * @internal
 */
final class CheckRelyingPartyIdIdHashTest extends TestCase
{
    #[Test]
    #[DataProvider('legacyFacets')]
    public function legacyFacetsAreAcceptedOnlyByTheDefaultPolicy(string $legacyFacet, bool $u2f): void
    {
        $fixture = new SpcCeremonyFixture();
        $record = $fixture->record();
        $options = $fixture->paymentOptions(SpcCeremonyFixture::context());
        $extensions = new AuthenticationExtensions();
        if ($u2f) {
            $record->credentialPublicKey = "\x04" . str_repeat("\0", 64);
        } else {
            $options->extensions['appid'] = $legacyFacet;
            $extensions['appid'] = true;
        }

        $clientDataFields = [
            'type' => 'webauthn.get',
            'challenge' => Base64UrlSafe::encodeUnpadded($options->challenge),
            'origin' => SpcCeremonyFixture::ORIGIN,
        ];
        $clientData = CollectedClientData::create(
            json_encode($clientDataFields, JSON_THROW_ON_ERROR),
            $clientDataFields
        );
        $strict = new CheckRelyingPartyIdIdHash(allowLegacyFacets: false);
        $strict->process(
            $record,
            self::response($clientData, SpcCeremonyFixture::RP_ID, $extensions),
            $options,
            null,
            SpcCeremonyFixture::RP_ID,
        );

        $legacy = self::response($clientData, $legacyFacet, $extensions);
        (new CheckRelyingPartyIdIdHash())->process($record, $legacy, $options, null, SpcCeremonyFixture::RP_ID);

        $this->expectException(AuthenticatorResponseVerificationException::class);
        $this->expectExceptionMessage('rpId hash mismatch.');
        $strict->process($record, $legacy, $options, null, SpcCeremonyFixture::RP_ID);
    }

    public static function legacyFacets(): iterable
    {
        yield 'AppID' => ['https://example.test/legacy', false];
        yield 'U2F origin' => [SpcCeremonyFixture::ORIGIN, true];
    }

    private static function response(
        CollectedClientData $clientData,
        string $rpId,
        AuthenticationExtensions $extensions,
    ): AuthenticatorAssertionResponse {
        $hash = hash('sha256', $rpId, true);
        $flags = "\x81";

        return AuthenticatorAssertionResponse::create(
            $clientData,
            AuthenticatorData::create($hash . $flags . pack('N', 1), $hash, $flags, 1, extensions: $extensions),
            '',
        );
    }
}
