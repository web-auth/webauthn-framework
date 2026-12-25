<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use function property_exists;
use ReflectionProperty;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Webauthn\Exception\InvalidDataException;
use Webauthn\PublicKeyCredentialEntity;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\AbstractTestCase;

/**
 * @internal
 */
final class EntityTest extends AbstractTestCase
{
    #[Test]
    public function publicKeyCredentialUserEntityCanBeSerializedAndDeserialized(): void
    {
        // Given
        $user = PublicKeyCredentialUserEntity::create('name', 'id', 'display_name');

        // When
        $serialized = $this->getSerializer()
            ->serialize($user, 'json', [
                AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            ]);

        // Then
        static::assertSame('name', $user->name);
        static::assertSame('display_name', $user->displayName);
        static::assertSame('id', $user->id);
        static::assertSame('{"id":"aWQ","name":"name","displayName":"display_name"}', $serialized);
    }

    #[Test]
    public function publicKeyCredentialRpEntityCanBeSerializedAndDeserialized(): void
    {
        // Given
        $rp = PublicKeyCredentialRpEntity::create('id');

        // When
        $serialized = $this->getSerializer()
            ->serialize($rp, 'json', [
                AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            ]);

        // Then
        static::assertSame('id', $rp->id);
        static::assertSame('{"id":"id","name":"id"}', $serialized);
    }

    #[Test]
    public function aDeserializedRelyingPartyIsSerializedBackWithItsRpIdAsName(): void
    {
        // Given
        $json = '{"id":"id","name":"My Application"}';

        // When
        $rp = $this->getSerializer()
            ->deserialize($json, PublicKeyCredentialRpEntity::class, 'json');

        // Then
        static::assertInstanceOf(PublicKeyCredentialRpEntity::class, $rp);
        static::assertSame('id', $rp->id);
        static::assertSame('{"id":"id","name":"id"}', $this->getSerializer()->serialize($rp, 'json'));
    }

    #[Test]
    public function theSerializedRelyingPartyIsEmptyWhenNeitherNameNorIdIsSet(): void
    {
        // Given
        $rp = PublicKeyCredentialRpEntity::create();

        // When
        $serialized = $this->getSerializer()
            ->serialize($rp, 'json', [
                AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            ]);

        // Then
        static::assertSame('null', $serialized);
    }

    #[Test]
    public function theAbstractEntityDeclaresNeitherTheNameNorTheIcon(): void
    {
        // Then
        static::assertFalse(property_exists(PublicKeyCredentialEntity::class, 'name'));
        static::assertFalse(property_exists(PublicKeyCredentialEntity::class, 'icon'));
    }

    #[Test]
    public function theUserEntityNameIsNotDeprecated(): void
    {
        // Given
        $property = new ReflectionProperty(PublicKeyCredentialUserEntity::class, 'name');

        // When
        $docComment = $property->getDocComment();

        // Then
        static::assertSame(PublicKeyCredentialUserEntity::class, $property->getDeclaringClass()->getName());
        static::assertIsString($docComment);
        static::assertStringNotContainsString('@deprecated', $docComment);
    }

    #[Test]
    public function theRelyingPartyEntityHasNoName(): void
    {
        // Then
        static::assertFalse(property_exists(PublicKeyCredentialRpEntity::class, 'name'));
    }

    #[Test]
    public function theUserEntityDoesNotTriggerAnyDeprecation(): void
    {
        // Given
        $messages = $this->collectDeprecations(
            static fn (): PublicKeyCredentialUserEntity => PublicKeyCredentialUserEntity::create(
                'name',
                'id',
                'display_name'
            )
        );

        // Then
        static::assertSame([], $messages);
    }

    #[Test]
    public function theRelyingPartyEntityDoesNotTriggerAnyDeprecation(): void
    {
        // Given
        $messages = $this->collectDeprecations(
            static fn (): PublicKeyCredentialRpEntity => PublicKeyCredentialRpEntity::create('id')
        );

        // Then
        static::assertSame([], $messages);
    }

    /**
     * @return iterable<string, array{callable(): PublicKeyCredentialRpEntity}>
     */
    public static function relyingPartiesBuiltAsIn5x(): iterable
    {
        yield 'create() with an empty name' => [
            static fn (): PublicKeyCredentialRpEntity => PublicKeyCredentialRpEntity::create('', 'id'),
        ];
        yield 'create() with a name' => [
            static fn (): PublicKeyCredentialRpEntity => PublicKeyCredentialRpEntity::create('My Application', 'id'),
        ];
        yield 'the constructor with an empty name' => [
            static fn (): PublicKeyCredentialRpEntity => new PublicKeyCredentialRpEntity('', 'id'),
        ];
        yield 'the constructor with a name' => [
            static fn (): PublicKeyCredentialRpEntity => new PublicKeyCredentialRpEntity('My Application', 'id'),
        ];
    }

    /**
     * @param callable(): PublicKeyCredentialRpEntity $factory
     */
    #[Test]
    #[DataProvider('relyingPartiesBuiltAsIn5x')]
    public function aRelyingPartyBuiltAsIn5xIsRefused(callable $factory): void
    {
        // Then
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage(
            'Since 6.0.0, PublicKeyCredentialRpEntity takes the RP ID as its only argument: remove the former "name" argument, as in create("example.com") instead of create("", "example.com").'
        );

        // When
        $factory();
    }

    #[Test]
    public function anEmptyRelyingPartyIdIsRefused(): void
    {
        // Then
        $this->expectException(InvalidDataException::class);
        $this->expectExceptionMessage(
            'The RP ID cannot be an empty string. Leave it null for the client to use the effective domain of the page.'
        );

        // When
        PublicKeyCredentialRpEntity::create('');
    }

    /**
     * @param callable():object $factory
     *
     * @return string[]
     */
    private function collectDeprecations(callable $factory): array
    {
        $messages = [];
        set_error_handler(static function (int $type, string $message) use (&$messages): bool {
            $messages[] = $message;

            return true;
        }, E_USER_DEPRECATED);

        try {
            $factory();
        } finally {
            restore_error_handler();
        }

        return $messages;
    }
}
