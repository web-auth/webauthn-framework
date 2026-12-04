<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Attestation;

use function json_decode;
use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\Tests\Bundle\Functional\MembersUserProviderAppKernel;
use Webauthn\Tests\Bundle\Functional\UserProvider;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * A creation controller that adds a credential to the account of the signed-in user finds the user entity by the
 * identifier of that user. The fixture user `admin`, of the user provider the passkeys sign in with, has the user
 * handle `foo`. The member `admin` belongs to another user provider: the identifier is the same, the account is not,
 * and the member must not receive creation options for the account of the fixture user.
 *
 * @internal
 */
final class NamesakeOfAnotherUserProviderTest extends WebauthnTestCase
{
    #[Test]
    #[DataProvider('provideCreationOptionsPaths')]
    public function aUserOfAnotherUserProviderCannotAddACredentialToTheAccountOfTheirNamesake(string $path): void
    {
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);

        $options = $this->askOptions($client, $path, [
            'PHP_AUTH_USER' => 'admin',
            'PHP_AUTH_PW' => 'password of the member',
        ]);

        static::assertSame('error', $options['status']);
        static::assertSame('Unable to find the user entity', $options['errorMessage']);
        static::assertArrayNotHasKey('user', $options);
        static::assertArrayNotHasKey('challenge', $options);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideCreationOptionsPaths(): iterable
    {
        yield 'the firewall the passkeys sign in with' => ['/devices/add/passkey/options'];
        yield 'another firewall, with the user provider of the members' => ['/members/passkey/options'];
    }

    #[Test]
    public function aUserOfTheUserProviderOfThePasskeysCanAddACredentialToTheirAccount(): void
    {
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);
        $client->loginUser(static::getContainer()->get(UserProvider::class)->loadUserByIdentifier('admin'));

        $options = $this->askOptions($client, '/devices/add/passkey/options', []);

        static::assertSame('ok', $options['status']);
        static::assertSame('admin', $options['user']['name']);
        static::assertSame(Base64UrlSafe::encodeUnpadded('foo'), $options['user']['id']);
    }

    protected static function getKernelClass(): string
    {
        return MembersUserProviderAppKernel::class;
    }

    /**
     * @param array<string, string> $credentials
     *
     * @return array<string, mixed>
     */
    private function askOptions(KernelBrowser $client, string $path, array $credentials): array
    {
        $client->request(Request::METHOD_POST, $path, [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_HOST' => 'localhost',
            ...$credentials,
        ], '{}');

        return json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
    }
}
