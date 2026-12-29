<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Attestation;

use function json_decode;
use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\SessionStorageKernel;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * Registration options requested for a username that is already taken must not let their holder register a credential
 * on that account. The fixture user `admin` has the user handle `foo`: the attacker only knows its username and holds a
 * software passkey of their own.
 *
 * @internal
 */
final class RegistrationOnExistingAccountTest extends WebauthnTestCase
{
    /**
     * A visitor gets registration options from the options helpers, which guess the user from the request body, and
     * submits the registration to the authenticator of the application that returns a WebauthnPassport.
     */
    #[Test]
    public function aVisitorCannotAddACredentialToAnExistingAccount(): void
    {
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);

        $passkey = new SoftwarePasskey();
        $options = $this->post($client, '/api/register/options', '{"username":"admin","displayName":"Not Admin"}');
        $crawler = $client->request(Request::METHOD_GET, '/login');
        $client->submit($crawler->selectButton('login')->form(), [
            '_assertion' => $passkey->attestation($options['challenge']),
        ]);

        static::assertResponseRedirects('/login');
        static::assertNotSame(Base64UrlSafe::encodeUnpadded('foo'), $options['user']['id']);
        static::assertNotSame('foo', $this->storedUserHandle($passkey));
    }

    protected static function getKernelClass(): string
    {
        return SessionStorageKernel::class;
    }

    private function storedUserHandle(SoftwarePasskey $passkey): ?string
    {
        return static::getContainer()->get(PublicKeyCredentialSourceRepository::class)
            ->findOneByCredentialId($passkey->credentialId)?->userHandle;
    }

    /**
     * @return array<string, mixed>
     */
    private function post(KernelBrowser $client, string $path, string $body): array
    {
        $client->request(Request::METHOD_POST, $path, [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_HOST' => 'localhost',
        ], $body);

        return json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
    }
}
