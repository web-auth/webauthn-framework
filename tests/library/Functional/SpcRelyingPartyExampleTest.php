<?php

declare(strict_types=1);

namespace Webauthn\Tests\Functional;

use DomainException;
use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\Tests\SpcCeremonyFixture as Fixture;

/**
 * @internal
 */
final class SpcRelyingPartyExampleTest extends TestCase
{
    #[Test]
    public function issuesFreshChallengesForStableRpAccountsAndIncludesAllAcceptedCredentials(): void
    {
        $handles = [
            'tenant-a' => [
                Fixture::RP_ID => [
                    'account' => random_bytes(64),
                ],
                'example.test' => [
                    'account' => random_bytes(64),
                ],
            ],
            'tenant-b' => [
                Fixture::RP_ID => [
                    'account' => random_bytes(64),
                ],
            ],
        ];
        $sharedRpHandle = $handles['tenant-a'][Fixture::RP_ID]['account'];
        $first = new Fixture(handle: $sharedRpHandle);
        $second = new Fixture(handle: $sharedRpHandle);
        $loginOnly = $first->record();
        $payment = $second->record();
        $all = [
            2 => $loginOnly,
            'payment' => $payment,
        ];
        $exclude = self::descriptors($all, $sharedRpHandle, Fixture::RP_ID);
        $options = $first->registrationOptions(excluded: $exclude);
        $retry = (new Fixture(handle: $sharedRpHandle))->registrationOptions(excluded: $exclude);

        static::assertSame($options->user->id, $retry->user->id);
        static::assertNotSame($options->user->id, $handles['tenant-a']['example.test']['account']);
        static::assertNotSame($options->user->id, $handles['tenant-b'][Fixture::RP_ID]['account']);
        static::assertNotSame($options->challenge, $retry->challenge);
        static::assertSame([], self::descriptors([], $sharedRpHandle, Fixture::RP_ID));

        $serializer = Fixture::serializer();
        $json = json_decode($serializer->serialize($options, 'json'), true, flags: JSON_THROW_ON_ERROR);
        static::assertSame([
            'isPayment' => true,
        ], $json['extensions']['payment']);
        static::assertSame('preferred', $json['authenticatorSelection']['residentKey']);
        static::assertSame($options->user->displayName, $json['user']['displayName']);
        static::assertSame(
            [Base64UrlSafe::encodeUnpadded($first->credentialId), Base64UrlSafe::encodeUnpadded($second->credentialId)],
            array_column($json['excludeCredentials'], 'id'),
        );
        static::assertTrue(array_is_list($json['excludeCredentials']));
    }

    #[Test]
    public function keepsASingleScopedLegacyCredentialInTheExclusionList(): void
    {
        $fixture = new Fixture();
        $record = $fixture->record();
        $record->rpId = null;
        $exclude = self::descriptors([
            'legacy' => $record,
        ], $fixture->handle, Fixture::RP_ID);
        $options = $fixture->registrationOptions(excluded: $exclude);
        $json = json_decode(Fixture::serializer()->serialize($options, 'json'), flags: JSON_THROW_ON_ERROR);

        static::assertSame([$fixture->credentialId], array_column($options->excludeCredentials, 'id'));
        static::assertIsArray($json->excludeCredentials);
        static::assertCount(1, $json->excludeCredentials);
        static::assertSame('public-key', $json->excludeCredentials[0]->type);
        static::assertSame($fixture->credentialId, Base64UrlSafe::decodeNoPadding($json->excludeCredentials[0]->id));
    }

    #[Test]
    public function rejectsAnInvalidEntryAfterAValidInventoryRecord(): void
    {
        $fixture = new Fixture();

        $this->expectException(DomainException::class);
        self::descriptors([$fixture->record(), null], $fixture->handle, Fixture::RP_ID);
    }

    #[Test]
    #[DataProvider('invalidRecords')]
    public function refusesAnInconsistentRegistrationInventory(string $field, ?string $value): void
    {
        $fixture = new Fixture();
        $record = $fixture->record();
        $record->{$field} = $value;
        $this->expectException(DomainException::class);

        self::descriptors([
            'record' => $record,
        ], $fixture->handle, Fixture::RP_ID);
    }

    public static function invalidRecords(): iterable
    {
        yield 'other RP' => ['rpId', 'other.example.test'];
        yield 'other account' => ['userHandle', 'another-account'];
        yield 'empty ID' => ['publicKeyCredentialId', ''];
        yield 'wrong type' => ['type', 'other'];
    }

    #[Test]
    public function permitsRelatedOriginEnrollmentUsingTheDedicatedRpId(): void
    {
        $fixture = new Fixture();
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins(['https://www.example.test']);
        $factory->setAttestationStatementSupportManager(Fixture::attestationSupport());
        $context = Fixture::context('https://www.example.test');
        $credential = self::parse($fixture->registration($context));
        $result = $factory->spcVerifier(new MockClock(Fixture::CLOCK))->register(
            $credential,
            $fixture->registrationOptions(),
            'www.example.test',
            $context,
        );

        static::assertSame(Fixture::RP_ID, $result->credentialRecord->rpId);
        static::assertSame($fixture->handle, $result->credentialRecord->userHandle);
        static::assertTrue($result->registrationPaymentVerified);
    }

    #[Test]
    #[DataProvider('eligibility')]
    public function rechecksEligibilityAndClaimsTheIssuedPayment(string $origin, string $authorization): void
    {
        $fixture = new Fixture();
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins([$origin]);
        $context = Fixture::context($origin);
        $verifiedRecord = $fixture->record();
        $registrations = [
            [
                'record' => $verifiedRecord,
                'confirmed' => true,
                'paymentOptIn' => true,
                'caller' => $origin,
                'instrument' => 'card-a',
            ],
            [
                'record' => (new Fixture(handle: $fixture->handle))->record(),
                'confirmed' => false,
                'paymentOptIn' => true,
                'caller' => $origin,
                'instrument' => 'card-a',
            ],
            [
                'record' => (new Fixture(handle: $fixture->handle))->record(),
                'confirmed' => true,
                'paymentOptIn' => false,
                'caller' => $origin,
                'instrument' => 'card-a',
            ],
            [
                'record' => (new Fixture(handle: $fixture->handle))->record(),
                'confirmed' => true,
                'paymentOptIn' => true,
                'caller' => $origin,
                'instrument' => 'card-b',
            ],
        ];
        $eligible = static fn (array $registration): bool => $registration['confirmed']
            && $registration['paymentOptIn'] && $registration['caller'] === $origin
            && $registration['instrument'] === 'card-a';
        $allowedRecords = array_column(array_filter($registrations, $eligible), 'record');
        $options = $fixture->paymentOptions($context);
        $options->allowCredentials = self::descriptors($allowedRecords, $fixture->handle, Fixture::RP_ID);
        static::assertCount(1, $options->allowCredentials);
        static::assertSame($fixture->credentialId, $options->allowCredentials[0]->id);

        $pending = $options;
        $credential = self::parse($fixture->payment($context));
        $verifier = $factory->spcVerifier(new MockClock(Fixture::CLOCK));
        $registrations[0] = match ($authorization) {
            'revoked' => array_replace($registrations[0], [
                'paymentOptIn' => false,
            ]),
            'caller' => array_replace($registrations[0], [
                'caller' => 'https://other.example.test',
            ]),
            'instrument' => array_replace($registrations[0], [
                'instrument' => 'card-b',
            ]),
            default => $registrations[0],
        };
        $redeem = static function () use (
            &$pending,
            $registrations,
            $eligible,
            $credential,
            $verifier,
            $verifiedRecord,
            $fixture,
            $context
        ): int {
            $issued = self::claimPayment($pending, $credential);
            $eligible($registrations[0]) || throw new DomainException('The payment is no longer authorized');

            return $verifier->verifyPayment($verifiedRecord, $credential, $issued, Fixture::RP_ID, $fixture->handle, $context)
                ->credentialRecord->counter;
        };
        if ($authorization === 'eligible') {
            static::assertSame(2, $redeem());
        } else {
            try {
                $redeem();
                static::fail('Revoked payment was verified');
            } catch (DomainException $exception) {
                static::assertSame('The payment is no longer authorized', $exception->getMessage());
                static::assertSame(1, $verifiedRecord->counter);
            }
        }
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('No pending payment');
        $redeem();
    }

    public static function eligibility(): iterable
    {
        foreach ([
            'first party' => Fixture::ORIGIN,
            'third party' => Fixture::MERCHANT,
        ] as $label => $origin) {
            foreach (['eligible', 'revoked', 'caller', 'instrument'] as $case) {
                yield $label . ' ' . $case => [$origin, $case];
            }
        }
    }

    #[Test]
    public function claimsOnlyTheChallengeForTheAuthorizedPaymentAndPhase(): void
    {
        $fixture = new Fixture();
        $context = Fixture::context();
        $record = $fixture->record();
        $verifier = (new CeremonyStepManagerFactory())->spcVerifier(new MockClock(Fixture::CLOCK));
        $pending = [];
        $responses = [];
        $completed = [];
        foreach ([
            'payment-a' => 2,
            'payment-b' => 3,
            'payment-a-continuation' => 4,
        ] as $operation => $counter) {
            $options = $fixture->paymentOptions($context);
            $options->challenge = random_bytes(32);
            $pending[$operation] = $options;
            $responses[$operation] = self::parse($fixture->payment($context, counter: $counter, clientChanges: [
                'challenge' => Base64UrlSafe::encodeUnpadded($options->challenge),
            ]));
        }
        $original = $pending;

        $redeem = static function (string $operation, SpcCredential $credential) use (
            &$pending,
            &$completed,
            $verifier,
            $record,
            $fixture,
            $context,
        ): int {
            // The authenticated endpoint supplies the operation and phase.
            $issued = self::claimPayment($pending[$operation], $credential);
            $result = $verifier->verifyPayment($record, $credential, $issued, Fixture::RP_ID, $fixture->handle, $context);
            $completed[] = $operation;

            return $result->credentialRecord->counter;
        };

        foreach ([
            ['payment-a', 'payment-b'],
            ['payment-b', 'payment-a'],
            ['payment-a', 'payment-a-continuation'],
            ['payment-a-continuation', 'payment-a'],
        ] as [$operation, $response]) {
            try {
                $redeem($operation, $responses[$response]);
                static::fail('A response crossed a pending operation or phase.');
            } catch (DomainException $exception) {
                static::assertSame('No pending payment', $exception->getMessage());
            }
        }
        static::assertSame($original, $pending);
        static::assertSame([], $completed);
        static::assertSame(1, $record->counter);

        $wrongTerms = Fixture::terms($context);
        $wrongTerms['total']['value'] = '0.00';
        $badFirst = self::parse($fixture->payment($context, $wrongTerms, clientChanges: [
            'challenge' => Base64UrlSafe::encodeUnpadded($original['payment-a']->challenge),
        ]));
        try {
            $redeem('payment-a', $badFirst);
            static::fail('A response with different terms completed the operation.');
        } catch (AuthenticatorResponseVerificationException $exception) {
            static::assertSame('The SPC payment total does not match.', $exception->getPrevious()?->getMessage());
        }
        try {
            $redeem('payment-a', $responses['payment-a']);
            static::fail('The failed verification restored its claim.');
        } catch (DomainException $exception) {
            static::assertSame('No pending payment', $exception->getMessage());
        }
        static::assertNull($pending['payment-a']);
        static::assertSame([], $completed);
        static::assertSame(1, $record->counter);

        static::assertSame(3, $redeem('payment-b', $responses['payment-b']));
        static::assertSame(4, $redeem('payment-a-continuation', $responses['payment-a-continuation']));
        static::assertSame(['payment-b', 'payment-a-continuation'], $completed);
    }

    private static function claimPayment(
        ?PublicKeyCredentialRequestOptions &$pending,
        SpcCredential $credential,
    ): PublicKeyCredentialRequestOptions {
        $challenge = $credential->credential->response->clientDataJSON->challenge;
        ($pending !== null && hash_equals($pending->challenge, $challenge)) || throw new DomainException('No pending payment');
        $issued = $pending;
        // A real application commits this single-use claim under its transaction lock before validating.
        $pending = null;

        return $issued;
    }

    /**
     * @param iterable<mixed> $completeInventory Already scoped by the application to a tenant and account.
     * @return list<PublicKeyCredentialDescriptor>
     */
    private static function descriptors(iterable $completeInventory, string $handle, string $rpId): array
    {
        $descriptors = [];
        foreach ($completeInventory as $record) {
            ($record instanceof CredentialRecord
                && $record->type === PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY
                && $record->publicKeyCredentialId !== '' && hash_equals($handle, $record->userHandle)
                && ($record->rpId === null || $record->rpId === $rpId))
                || throw new DomainException('Registration inventory does not belong to the selected account');
            $descriptors[] = $record->getPublicKeyCredentialDescriptor();
        }

        return $descriptors;
    }

    private static function parse(array $credential): SpcCredential
    {
        return SpcCredential::fromJson(json_encode($credential, JSON_THROW_ON_ERROR), Fixture::serializer());
    }
}
