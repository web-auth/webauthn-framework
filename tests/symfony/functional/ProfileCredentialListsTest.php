<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Webauthn\Bundle\CredentialOptionsBuilder\ProfileBasedCreationOptionsBuilder;
use Webauthn\Bundle\CredentialOptionsBuilder\ProfileBasedRequestOptionsBuilder;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory;
use Webauthn\Bundle\Service\PublicKeyCredentialRequestOptionsFactory;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\Bundle\Unit\Service\Fixture\KeyPreservingCredentialRepository;
use Webauthn\Tests\CredentialListFixture;

/**
 * @internal
 */
final class ProfileCredentialListsTest extends KernelTestCase
{
    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     */
    #[Test]
    #[DataProviderExternal(CredentialListFixture::class, 'lists')]
    public function theCreationProfileBuildsAndSerializesAnOrderedExclusionList(array $credentials): void
    {
        self::bootKernel();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new KeyPreservingCredentialRepository($credentials, $user->id);
        static::assertSame(array_keys($credentials), array_keys($repository->findAllForUserEntity($user)));
        $serializer = self::serializer();

        $options = self::creationBuilder($repository)->getFromRequest(self::jsonRequest('{}'), $user);

        static::assertTrue(array_is_list($options->excludeCredentials));
        static::assertEquals(array_values($credentials), $options->excludeCredentials);
        $payload = json_decode($serializer->serialize($options, 'json'), flags: JSON_THROW_ON_ERROR);
        static::assertIsArray($payload->excludeCredentials);
        static::assertSame(
            CredentialListFixture::serializedDescriptors($credentials),
            array_map(get_object_vars(...), $payload->excludeCredentials),
        );
    }

    #[Test]
    public function theCreationProfileHidesExclusionsWithoutQueryingTheCredentialRepository(): void
    {
        self::bootKernel();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = $this->createMock(CredentialRecordRepositoryInterface::class);
        $repository->expects(static::never())->method('findAllForUserEntity');

        $options = self::creationBuilder($repository)->getFromRequest(
            self::jsonRequest('{}'),
            $user,
            hideExistingExcludedCredentials: true,
        );

        static::assertSame([], $options->excludeCredentials);
        $payload = json_decode(self::serializer()->serialize($options, 'json'), flags: JSON_THROW_ON_ERROR);
        static::assertSame([], $payload->excludeCredentials);
    }

    /**
     * @param array<array-key, PublicKeyCredentialDescriptor> $credentials
     */
    #[Test]
    #[DataProviderExternal(CredentialListFixture::class, 'lists')]
    public function theRequestProfileBuildsAndSerializesAnOrderedAllowlist(array $credentials): void
    {
        self::bootKernel();
        $user = PublicKeyCredentialUserEntity::create('alice', 'user-handle', 'Alice');
        $repository = new KeyPreservingCredentialRepository($credentials, $user->id);
        static::assertSame(array_keys($credentials), array_keys($repository->findAllForUserEntity($user)));
        $users = static::createStub(PublicKeyCredentialUserEntityRepositoryInterface::class);
        $users->method('findOneByUsername')->willReturnMap([['alice', $user]]);
        $serializer = self::serializer();
        $builder = new ProfileBasedRequestOptionsBuilder(
            $serializer,
            self::validator(),
            $users,
            $repository,
            new PublicKeyCredentialRequestOptionsFactory([
                'profile' => [
                    'challenge_length' => 32,
                    'rp_id' => 'example.com',
                    'extensions' => [],
                ],
            ]),
            'profile',
        );

        $options = $builder->getFromRequest(self::jsonRequest('{"username":"alice"}'));

        static::assertTrue(array_is_list($options->allowCredentials));
        static::assertEquals(array_values($credentials), $options->allowCredentials);
        $payload = json_decode($serializer->serialize($options, 'json'), flags: JSON_THROW_ON_ERROR);
        static::assertIsArray($payload->allowCredentials);
        static::assertSame(
            CredentialListFixture::serializedDescriptors($credentials),
            array_map(get_object_vars(...), $payload->allowCredentials),
        );
    }

    private static function creationBuilder(
        CredentialRecordRepositoryInterface $repository
    ): ProfileBasedCreationOptionsBuilder {
        return new ProfileBasedCreationOptionsBuilder(
            self::serializer(),
            self::validator(),
            $repository,
            new PublicKeyCredentialCreationOptionsFactory([
                'profile' => [
                    'rp' => [
                        'name' => 'Example',
                        'id' => 'example.com',
                    ],
                    'challenge_length' => 32,
                    'authenticator_selection_criteria' => [
                        'authenticator_attachment' => null,
                        'resident_key' => null,
                    ],
                    'public_key_credential_parameters' => [-7],
                    'extensions' => [],
                ],
            ]),
            'profile',
        );
    }

    private static function serializer(): SerializerInterface
    {
        $serializer = self::getContainer()->get('serializer');
        static::assertInstanceOf(SerializerInterface::class, $serializer);

        return $serializer;
    }

    private static function validator(): ValidatorInterface
    {
        $validator = self::getContainer()->get('validator');
        static::assertInstanceOf(ValidatorInterface::class, $validator);

        return $validator;
    }

    private static function jsonRequest(string $content): Request
    {
        return Request::create('/options', Request::METHOD_POST, [], [], [], [
            'CONTENT_TYPE' => 'application/json',
        ], $content);
    }
}
