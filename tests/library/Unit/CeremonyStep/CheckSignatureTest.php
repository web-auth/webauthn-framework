<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\CeremonyStep;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorData;
use Webauthn\CeremonyStep\CheckSignature;
use Webauthn\CollectedClientData;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\Tests\MockedCredentialRecordTrait;

/**
 * @internal
 */
final class CheckSignatureTest extends TestCase
{
    use MockedCredentialRecordTrait;

    /**
     * The ES256 signature is a DER sequence whose second INTEGER has an unnecessary leading zero, which the DER
     * decoder refuses as a non-minimal integer.
     */
    #[Test]
    public function aNonMinimalDerIntegerCausesAnAssertionVerificationFailure(): void
    {
        $credential = $this->createCredentialRecord(
            'credential-id',
            'user-handle',
            0,
            Uuid::v4(),
            base64_decode(
                'pQECAyYgASFYIJV56vRrFusoDf9hm3iDmllcxxXzzKyO9WruKw4kWx7zIlgg/nq63l8IMJcIdKDJcXRh9hoz0L+nVwP1Oxil3/oNQYs=',
                true
            )
        );
        $response = AuthenticatorAssertionResponse::create(
            CollectedClientData::create('{}', [
                'type' => 'webauthn.get',
                'challenge' => 'Y2hhbGxlbmdl',
                'origin' => 'https://example.com',
            ]),
            AuthenticatorData::create('', hash('sha256', 'example.com', true), "\x01", 1),
            hex2bin('300702010102020022')
        );

        try {
            (new CheckSignature())->process(
                $credential,
                $response,
                PublicKeyCredentialRequestOptions::create('challenge'),
                'user-handle',
                'example.com'
            );
            static::fail('The malformed signature was accepted.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('Invalid signature.', $exception->getMessage());
            static::assertInstanceOf(InvalidArgumentException::class, $exception->getPrevious());
        }
    }
}
