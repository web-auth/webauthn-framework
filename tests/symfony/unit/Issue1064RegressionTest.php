<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Issue #1064: a creation profile with neither `rp.id` nor the deprecated `rp.name` let each host the application is
 * served on keep its own passkeys, but the serialized options carried no `rp` at all, which the WebAuthn IDL requires.
 * The Relying Party ID of such a profile is now the host of the current request, the one the bundle already verifies
 * the ceremony against, and the name follows the ID.
 *
 * @see https://github.com/web-auth/webauthn-framework/issues/1064
 * @internal
 */
final class Issue1064RegressionTest extends TestCase
{
    #[Test]
    public function aProfileWithoutRelyingPartyTakesTheHostOfTheRequest(): void
    {
        $factory = new PublicKeyCredentialCreationOptionsFactory(
            $this->profiles(rpName: '', rpId: null),
            $this->requestStack('https://app.example.org:8443/register/options')
        );

        $options = $factory->create('default', $this->userEntity());

        static::assertSame('app.example.org', $options->rp->id);
        static::assertSame('', $options->rp->name);
        static::assertSame([
            'id' => 'app.example.org',
            'name' => 'app.example.org',
        ], $this->normalizedOptions($options)['rp']);
    }

    #[Test]
    public function eachHostGetsItsOwnRelyingPartyId(): void
    {
        $requestStack = $this->requestStack('https://staging.example.org/register/options');
        $factory = new PublicKeyCredentialCreationOptionsFactory($this->profiles(rpName: '', rpId: null), $requestStack);

        $staging = $factory->create('default', $this->userEntity());
        $requestStack->push(Request::create('https://localhost/register/options'));
        $local = $factory->create('default', $this->userEntity());

        static::assertSame('staging.example.org', $staging->rp->id);
        static::assertSame('localhost', $local->rp->id);
    }

    #[Test]
    public function aConfiguredRelyingPartyIdIsKept(): void
    {
        $factory = new PublicKeyCredentialCreationOptionsFactory(
            $this->profiles(rpName: '', rpId: 'example.com'),
            $this->requestStack('https://app.example.org/register/options')
        );

        $options = $factory->create('default', $this->userEntity());

        static::assertSame('example.com', $options->rp->id);
    }

    #[Test]
    public function aConfiguredNameWithoutIdIsKept(): void
    {
        $factory = new PublicKeyCredentialCreationOptionsFactory(
            $this->profiles(rpName: 'My Application', rpId: null),
            $this->requestStack('https://app.example.org/register/options')
        );

        $options = $factory->create('default', $this->userEntity());

        static::assertNull($options->rp->id);
        static::assertSame([
            'name' => 'My Application',
        ], $this->normalizedOptions($options)['rp']);
    }

    #[Test]
    public function withoutRequestTheProfileIsUnchanged(): void
    {
        $factory = new PublicKeyCredentialCreationOptionsFactory(
            $this->profiles(rpName: '', rpId: null),
            new RequestStack()
        );

        $options = $factory->create('default', $this->userEntity());

        static::assertNull($options->rp->id);
        static::assertArrayNotHasKey('rp', $this->normalizedOptions($options));
    }

    private function requestStack(string $uri): RequestStack
    {
        $requestStack = new RequestStack();
        $requestStack->push(Request::create($uri));

        return $requestStack;
    }

    /**
     * @return array<string, mixed>
     */
    private function normalizedOptions(PublicKeyCredentialCreationOptions $options): array
    {
        $serializer = (new WebauthnSerializerFactory(new AttestationStatementSupportManager()))->create();
        $normalized = $serializer->normalize($options, 'json', [
            AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
        ]);
        static::assertIsArray($normalized);

        return $normalized;
    }

    /**
     * @return array<string, array{rp: array{name: string, id: ?string}, challenge_length: int, attestation_conveyance: ?string, authenticator_selection_criteria: array{authenticator_attachment: ?string, user_verification: ?string, resident_key: ?string}, public_key_credential_parameters: list<int>, extensions: array<string, mixed>, conditional_create: bool}>
     */
    private function profiles(string $rpName, ?string $rpId): array
    {
        return [
            'default' => [
                'rp' => [
                    'name' => $rpName,
                    'id' => $rpId,
                ],
                'challenge_length' => 32,
                'attestation_conveyance' => null,
                'authenticator_selection_criteria' => [
                    'authenticator_attachment' => null,
                    'user_verification' => 'preferred',
                    'resident_key' => null,
                ],
                'public_key_credential_parameters' => [-7],
                'extensions' => [],
                'conditional_create' => false,
            ],
        ];
    }

    private function userEntity(): PublicKeyCredentialUserEntity
    {
        return PublicKeyCredentialUserEntity::create('alice', 'uid-alice', 'Alice');
    }
}
