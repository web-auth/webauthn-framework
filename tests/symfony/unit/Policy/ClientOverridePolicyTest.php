<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Policy;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Policy\ClientOverrideRule;

/**
 * @internal
 */
final class ClientOverridePolicyTest extends TestCase
{
    #[Test]
    public function aFieldWithoutARuleIsNotOverridable(): void
    {
        $policy = ClientOverridePolicy::fromRules();

        static::assertFalse($policy->canOverride('user_verification'));
        static::assertFalse($policy->isValueAllowed('user_verification', 'preferred'));
    }

    #[Test]
    public function fromRulesAcceptsAnyValueWhenTheRuleHasNoAllowList(): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::any());

        static::assertTrue($policy->canOverride('extensions'));
        static::assertTrue($policy->isValueAllowed('extensions', [
            'credProps' => true,
        ]));
    }

    #[Test]
    public function fromRulesRestrictsValuesWhenAnAllowListIsProvided(): void
    {
        $policy = ClientOverridePolicy::fromRules(
            userVerification: ClientOverrideRule::restrictTo(['preferred', 'required']),
        );

        static::assertTrue($policy->isValueAllowed('user_verification', 'preferred'));
        static::assertTrue($policy->isValueAllowed('user_verification', 'required'));
        static::assertFalse($policy->isValueAllowed('user_verification', 'discouraged'));
    }

    #[Test]
    public function getEffectiveValueFallsBackToTheProfileWhenTheClientValueIsNull(): void
    {
        $policy = ClientOverridePolicy::fromRules(userVerification: ClientOverrideRule::any());

        static::assertSame('preferred', $policy->getEffectiveValue('user_verification', null, 'preferred'));
    }

    #[Test]
    public function getEffectiveValueFallsBackWhenTheClientSubmitsADisallowedValue(): void
    {
        $policy = ClientOverridePolicy::fromRules(
            userVerification: ClientOverrideRule::restrictTo(['preferred', 'required']),
        );

        static::assertSame(
            'preferred',
            $policy->getEffectiveValue('user_verification', 'discouraged', 'preferred'),
        );
    }

    #[Test]
    public function getEffectiveValueAcceptsTheClientValueWhenItPassesTheAllowList(): void
    {
        $policy = ClientOverridePolicy::fromRules(
            userVerification: ClientOverrideRule::restrictTo(['preferred', 'required']),
        );

        static::assertSame('required', $policy->getEffectiveValue('user_verification', 'required', 'preferred'));
    }

    #[Test]
    public function legacyArrayShapeRemainsAFirstClassConstructorPath(): void
    {
        $policy = new ClientOverridePolicy([
            'user_verification' => [
                'enabled' => true,
                'allowed_values' => ['preferred', 'required'],
            ],
            'extensions' => [
                'enabled' => true,
            ],
        ]);

        static::assertTrue($policy->canOverride('user_verification'));
        static::assertTrue($policy->isValueAllowed('user_verification', 'required'));
        static::assertFalse($policy->isValueAllowed('user_verification', 'discouraged'));

        static::assertTrue($policy->canOverride('extensions'));
        static::assertTrue($policy->isValueAllowed('extensions', 'anything'));
    }

    #[Test]
    public function legacyArrayShapeSkipsFieldsWithEnabledFalse(): void
    {
        $policy = new ClientOverridePolicy([
            'user_verification' => [
                'enabled' => false,
                'allowed_values' => ['preferred', 'required'],
            ],
        ]);

        static::assertFalse($policy->canOverride('user_verification'));
    }

    #[Test]
    public function constructorAcceptsAMixOfTypedAndLegacyEntries(): void
    {
        $policy = new ClientOverridePolicy([
            'user_verification' => ClientOverrideRule::restrictTo(['preferred']),
            'extensions' => [
                'enabled' => true,
            ],
            'mediation' => [
                'enabled' => false,
            ],
        ]);

        static::assertTrue($policy->canOverride('user_verification'));
        static::assertTrue($policy->canOverride('extensions'));
        static::assertFalse($policy->canOverride('mediation'));
    }

    #[Test]
    public function theServerExtensionsAreKeptWhenTheClientSendsAnEmptyObject(): void
    {
        $server = self::serverExtensions();

        $effective = (new ClientOverridePolicy([
            'extensions' => [
                'enabled' => true,
            ],
        ]))->getEffectiveExtensions([], $server);

        static::assertSame(['payment', 'credProps'], array_keys($effective->extensions));
        static::assertSame($server->get('payment')->value, $effective->get('payment')->value);
    }

    #[Test]
    public function theClientCanAddExtensionsButNeitherRemoveNorReplaceTheServerOnes(): void
    {
        $effective = (new ClientOverridePolicy([
            'extensions' => [
                'enabled' => true,
            ],
        ]))->getEffectiveExtensions([
            'payment' => [
                'isPayment' => false,
            ],
            'credProps' => false,
            'uvm' => true,
            0 => 'not an extension identifier',
        ], self::serverExtensions());

        static::assertSame(['payment', 'credProps', 'uvm'], array_keys($effective->extensions));
        static::assertSame([
            'isPayment' => true,
        ], $effective->get('payment')->value);
        static::assertTrue($effective->get('credProps')->value);
        static::assertTrue($effective->get('uvm')->value);
    }

    #[Test]
    public function theServerExtensionsAreKeptWhenTheExtensionsAreNotOverridable(): void
    {
        $server = self::serverExtensions();

        static::assertSame($server, (new ClientOverridePolicy())->getEffectiveExtensions([
            'uvm' => true,
        ], $server));
        static::assertSame($server, (new ClientOverridePolicy([
            'extensions' => [
                'enabled' => true,
            ],
        ]))->getEffectiveExtensions(null, $server));
    }

    /**
     * @return iterable<string, array{ClientOverridePolicy}>
     */
    public static function policiesThatAcceptTwoExtensions(): iterable
    {
        yield 'typed rule' => [
            ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::restrictTo(['uvm', 'credProtect'])),
        ];
        yield 'nested array' => [
            new ClientOverridePolicy([
                'extensions' => [
                    'enabled' => true,
                    'allowed_values' => ['uvm', 'credProtect'],
                ],
            ]),
        ];
    }

    #[Test]
    #[DataProvider('policiesThatAcceptTwoExtensions')]
    public function theClientOnlyAddsTheExtensionsTheRuleAccepts(ClientOverridePolicy $policy): void
    {
        $effective = $policy->getEffectiveExtensions([
            'credBlob' => 'not accepted',
            'uvm' => true,
            'minPinLength' => true,
            'credProtect' => 2,
        ], AuthenticationExtensions::create());

        static::assertSame(['uvm', 'credProtect'], array_keys($effective->extensions));
        static::assertTrue($effective->get('uvm')->value);
        static::assertSame(2, $effective->get('credProtect')->value);
    }

    #[Test]
    public function aRuleThatAcceptsNoExtensionLetsTheClientAddNone(): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::restrictTo([]));

        $effective = $policy->getEffectiveExtensions([
            'uvm' => true,
        ], self::serverExtensions());

        static::assertSame(['payment', 'credProps'], array_keys($effective->extensions));
    }

    #[Test]
    public function theRuleDoesNotApplyToTheExtensionsOfTheServer(): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::restrictTo(['uvm']));

        $effective = $policy->getEffectiveExtensions([
            'uvm' => true,
        ], self::serverExtensions());

        static::assertSame(['payment', 'credProps', 'uvm'], array_keys($effective->extensions));
    }

    /**
     * @return iterable<string, array{ClientOverrideRule}>
     */
    public static function rulesOnTheExtensions(): iterable
    {
        yield 'any extension' => [ClientOverrideRule::any()];
        yield 'a list that names them' => [
            ClientOverrideRule::restrictTo(['appid', 'appidExclude', 'payment', 'uvm']),
        ];
    }

    #[Test]
    #[DataProvider('rulesOnTheExtensions')]
    public function theClientNeverAddsAnExtensionThatChangesTheVerification(ClientOverrideRule $rule): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: $rule);

        $effective = $policy->getEffectiveExtensions([
            'appid' => 'https://other.example',
            'appidExclude' => 'https://other.example',
            'payment' => [
                'isPayment' => true,
            ],
            'uvm' => true,
        ], AuthenticationExtensions::create());

        static::assertSame(['uvm'], array_keys($effective->extensions));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function extensionsReservedToTheServer(): iterable
    {
        yield 'appid' => ['appid'];
        yield 'appidExclude' => ['appidExclude'];
        yield 'payment' => ['payment'];
    }

    #[Test]
    #[DataProvider('extensionsReservedToTheServer')]
    public function theServerCanSetAnExtensionThatChangesTheVerification(string $identifier): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::any());

        $effective = $policy->getEffectiveExtensions([
            $identifier => 'client value',
        ], AuthenticationExtensions::create([AuthenticationExtension::create($identifier, 'server value')]));

        static::assertSame('server value', $effective->get($identifier)->value);
    }

    #[Test]
    #[DataProvider('extensionsReservedToTheServer')]
    public function anExtensionReservedToTheServerIsNotAnAllowedValue(string $identifier): void
    {
        $policy = ClientOverridePolicy::fromRules(extensions: ClientOverrideRule::any());

        static::assertFalse($policy->isValueAllowed('extensions', $identifier));
        static::assertTrue($policy->isValueAllowed('extensions', 'uvm'));
    }

    private static function serverExtensions(): AuthenticationExtensions
    {
        return AuthenticationExtensions::create([
            AuthenticationExtension::create('payment', [
                'isPayment' => true,
            ]),
            AuthenticationExtension::create('credProps', true),
        ]);
    }
}
