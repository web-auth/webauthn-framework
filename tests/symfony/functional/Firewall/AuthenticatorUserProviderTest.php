<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Firewall;

use function bin2hex;
use function json_decode;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use function random_bytes;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Webauthn\Tests\Bundle\Functional\Attestation\SoftwarePasskey;
use Webauthn\Tests\Bundle\Functional\AuthenticatorUserProviderAppKernel;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialUserEntityRepository;
use Webauthn\Tests\Bundle\Functional\User;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * The "main" firewall names the "staff" user provider, which only knows the "operator" account, and its "webauthn"
 * authenticator names the "default" one. A registration signs in the user its provider returns for the new username:
 * that user comes from the provider of the authenticator, not from the one of the firewall, which does not know it.
 *
 * @internal
 */
final class AuthenticatorUserProviderTest extends WebauthnTestCase
{
    #[Test]
    public function theAuthenticatorLoadsTheUserFromItsOwnUserProvider(): void
    {
        $username = 'visitor-' . bin2hex(random_bytes(4));
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);
        $client->disableReboot();
        static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->ensureUserDoesNotExist($username);
        $passkey = new SoftwarePasskey();

        $options = $this->post($client, '/api/register/options', json_encode([
            'username' => $username,
        ], JSON_THROW_ON_ERROR));
        $result = $this->post($client, '/api/register', $passkey->attestation($options['challenge']));

        static::assertResponseIsSuccessful();
        static::assertSame('ok', $result['status']);
        $token = unserialize((string) $client->getRequest()->getSession()->get('_security_main'));
        static::assertInstanceOf(TokenInterface::class, $token);
        static::assertInstanceOf(User::class, $token->getUser());
        static::assertSame($username, $token->getUserIdentifier());
    }

    protected static function getKernelClass(): string
    {
        return AuthenticatorUserProviderAppKernel::class;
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
