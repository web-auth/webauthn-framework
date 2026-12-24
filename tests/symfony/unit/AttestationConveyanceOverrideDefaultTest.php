<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Webauthn\Bundle\DependencyInjection\Configuration;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Policy\ClientOverrideRule;
use Webauthn\PublicKeyCredentialCreationOptions;

/**
 * With the default client override policy, a creation profile that requests attestation keeps it: the client cannot
 * ask for the "none" conveyance, under which the attestation statement is not verified. It can still ask for another
 * conveyance, and every one of them is verified.
 *
 * @internal
 */
final class AttestationConveyanceOverrideDefaultTest extends TestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function profileConveyancesThatRequestAttestation(): iterable
    {
        yield 'indirect' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT];
        yield 'direct' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT];
        yield 'enterprise' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE];
    }

    #[Test]
    #[DataProvider('profileConveyancesThatRequestAttestation')]
    public function theClientCannotWaiveTheAttestationTheProfileRequests(string $profileConveyance): void
    {
        static::assertSame(
            $profileConveyance,
            self::defaultPolicy()->getEffectiveValue(
                'attestation_conveyance',
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                $profileConveyance
            )
        );
    }

    #[Test]
    public function theClientCanStillAskForAnotherVerifiedConveyance(): void
    {
        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
            self::defaultPolicy()->getEffectiveValue(
                'attestation_conveyance',
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT
            )
        );
    }

    /**
     * @return iterable<string, array{ClientOverridePolicy, string}>
     */
    public static function policiesAndRequestedConveyances(): iterable
    {
        $policies = [
            'default policy' => self::defaultPolicy(),
            'rule restricted to the verified conveyances' => new ClientOverridePolicy([
                'attestation_conveyance' => ClientOverrideRule::restrictTo(['indirect', 'direct', 'enterprise']),
            ]),
            'rule restricted to a list with none' => new ClientOverridePolicy([
                'attestation_conveyance' => ClientOverrideRule::restrictTo(['none', 'indirect', 'direct']),
            ]),
            'legacy rule with none' => new ClientOverridePolicy([
                'attestation_conveyance' => [
                    'enabled' => true,
                    'allowed_values' => ['none', 'indirect', 'direct', 'enterprise'],
                ],
            ]),
            'rule accepting any value' => new ClientOverridePolicy([
                'attestation_conveyance' => ClientOverrideRule::any(),
            ]),
        ];
        $conveyances = [
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
        ];
        foreach ($policies as $description => $policy) {
            foreach ($conveyances as $conveyance) {
                yield $description . ', ' . $conveyance => [$policy, $conveyance];
            }
        }
    }

    /**
     * The trust anchors pinned for the enterprise attestations apply under the "enterprise" conveyance: a client that
     * got "indirect" or "direct" instead would have its attestation verified against the metadata, and one that got
     * "none" would not have it verified at all. That conveyance is therefore the decision of the server alone.
     */
    #[Test]
    #[DataProvider('policiesAndRequestedConveyances')]
    public function theClientNeverReplacesTheEnterpriseConveyanceOfTheServer(
        ClientOverridePolicy $policy,
        string $requestedConveyance
    ): void {
        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE,
            $policy->getEffectiveValue(
                'attestation_conveyance',
                $requestedConveyance,
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_ENTERPRISE
            )
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function serverConveyancesOtherThanEnterprise(): iterable
    {
        yield 'none' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE];
        yield 'indirect' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT];
        yield 'direct' => [PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT];
    }

    /**
     * Under any other conveyance of the server, a rule that accepts "none" keeps its documented meaning.
     */
    #[Test]
    #[DataProvider('serverConveyancesOtherThanEnterprise')]
    public function aRuleThatAcceptsNoneStillLetsTheClientWaiveAnotherConveyance(string $serverConveyance): void
    {
        $policy = new ClientOverridePolicy([
            'attestation_conveyance' => ClientOverrideRule::any(),
        ]);

        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $policy->getEffectiveValue(
                'attestation_conveyance',
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                $serverConveyance
            )
        );
    }

    #[Test]
    public function theEnterpriseConveyanceOnlyBindsTheAttestationConveyanceField(): void
    {
        $policy = new ClientOverridePolicy([
            'mediation' => ClientOverrideRule::any(),
        ]);

        static::assertSame('conditional', $policy->getEffectiveValue('mediation', 'conditional', 'enterprise'));
    }

    #[Test]
    public function theClientCanStillChooseBetweenTheOtherVerifiedConveyances(): void
    {
        static::assertSame(
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
            self::defaultPolicy()->getEffectiveValue(
                'attestation_conveyance',
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT
            )
        );
    }

    private static function defaultPolicy(): ClientOverridePolicy
    {
        $config = (new Processor())->processConfiguration(new Configuration('webauthn'), []);

        return new ClientOverridePolicy($config['client_override_policy']);
    }
}
