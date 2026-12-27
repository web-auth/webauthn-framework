<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Firewall;

use function bin2hex;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use function random_bytes;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Webauthn\Tests\Bundle\Functional\Assertion\SecurityKey;
use Webauthn\Tests\Bundle\Functional\Attestation\SoftwarePasskey;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialUserEntityRepository;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * The "main" firewall checks the origin of its sign-in and registration ceremonies against the root `allowed_origins`
 * of the bundle (`https://localhost`, `https://localhost:8443`, `https://bar.acme`, ...) with `allow_subdomains` off,
 * as the controllers of the bundle do. The firewall sets no `secured_rp_ids`. The requests reach the RP on
 * `https://localhost`, and the credentials are scoped to the RP ID `localhost`.
 *
 * @internal
 */
final class FirewallOriginTest extends WebauthnTestCase
{
    #[Test]
    #[DataProvider('originsOfTheList')]
    public function theFirewallSignsInWithAnOriginOfTheList(string $origin): void
    {
        $client = $this->createHttpsClient();
        $securityKey = $this->registerSecurityKeyOfAdmin();

        $challenge = $this->post($client, '/api/login/options', '{"username":"admin"}')['challenge'];
        $result = $this->post($client, '/api/login', $securityKey->getAssertion($challenge, $origin, true));

        static::assertResponseIsSuccessful();
        static::assertSame([
            'status' => 'ok',
            'errorMessage' => '',
            'userIdentifier' => 'admin',
        ], $result);
    }

    #[Test]
    #[DataProvider('originsOutsideTheList')]
    public function theFirewallRefusesToSignInWithAnOriginOutsideTheList(string $origin, string $errorMessage): void
    {
        $client = $this->createHttpsClient();
        $securityKey = $this->registerSecurityKeyOfAdmin();

        $challenge = $this->post($client, '/api/login/options', '{"username":"admin"}')['challenge'];
        $result = $this->post($client, '/api/login', $securityKey->getAssertion($challenge, $origin, true));

        static::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        static::assertSame([
            'status' => 'error',
            'errorMessage' => $errorMessage,
        ], $result);
    }

    #[Test]
    #[DataProvider('originsOfTheList')]
    public function theFirewallRegistersWithAnOriginOfTheList(string $origin): void
    {
        $client = $this->createHttpsClient();
        $username = $this->newUsername();
        $passkey = new SoftwarePasskey();

        $challenge = $this->post($client, '/api/register/options', $this->usernameBody($username))['challenge'];
        $result = $this->post($client, '/api/register', $passkey->attestation($challenge, $origin));

        static::assertResponseIsSuccessful();
        static::assertSame('ok', $result['status']);
        static::assertNotNull(
            static::getContainer()->get(PublicKeyCredentialSourceRepository::class)->findOneByCredentialId(
                $passkey->credentialId
            )
        );
    }

    #[Test]
    #[DataProvider('originsOutsideTheList')]
    public function theFirewallRefusesToRegisterWithAnOriginOutsideTheList(string $origin, string $errorMessage): void
    {
        $client = $this->createHttpsClient();
        $username = $this->newUsername();
        $passkey = new SoftwarePasskey();

        $challenge = $this->post($client, '/api/register/options', $this->usernameBody($username))['challenge'];
        $result = $this->post($client, '/api/register', $passkey->attestation($challenge, $origin));

        static::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        static::assertSame([
            'status' => 'error',
            'errorMessage' => $errorMessage,
        ], $result);
        static::assertNull(
            static::getContainer()->get(PublicKeyCredentialSourceRepository::class)->findOneByCredentialId(
                $passkey->credentialId
            )
        );
        static::assertNull(
            static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->findOneByUsername($username)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function originsOfTheList(): iterable
    {
        yield 'host of the RP' => ['https://localhost'];
        yield 'host of the RP with the default port' => ['https://localhost:443'];
        yield 'listed port of the host of the RP' => ['https://localhost:8443'];
        yield 'listed origin on another host' => ['https://bar.acme'];
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function originsOutsideTheList(): iterable
    {
        yield 'unlisted port of the host of the RP' => [
            'https://localhost:9443',
            'Invalid origin. Not in the list of allowed origins.',
        ];
        yield 'subdomain of the host of the RP' => [
            'https://foo.localhost',
            'Invalid origin. Subdomains are not allowed.',
        ];
        yield 'plain HTTP on the host of the RP' => [
            'http://localhost',
            'Invalid origin. Not in the list of allowed origins.',
        ];
        yield 'unlisted host' => ['https://evil.test', 'Invalid origin. Not in the list of allowed origins.'];
    }

    /**
     * The kernel is not rebooted between two requests, so that the repositories read after a request are the ones that
     * request wrote to.
     */
    private function createHttpsClient(): KernelBrowser
    {
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);
        $client->disableReboot();

        return $client;
    }

    private function registerSecurityKeyOfAdmin(): SecurityKey
    {
        $securityKey = new SecurityKey('localhost');
        static::getContainer()->get(PublicKeyCredentialSourceRepository::class)
            ->saveCredentialSource($securityKey->credentialRecordFor('foo'));

        return $securityKey;
    }

    private function newUsername(): string
    {
        $username = 'visitor-' . bin2hex(random_bytes(4));
        static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->ensureUserDoesNotExist($username);

        return $username;
    }

    private function usernameBody(string $username): string
    {
        return json_encode([
            'username' => $username,
            'displayName' => $username,
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * @return array<string, mixed>
     */
    private function post(KernelBrowser $client, string $path, string $body): array
    {
        $client->request(Request::METHOD_POST, $path, [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_HOST' => 'localhost',
            'HTTPS' => 'on',
        ], $body);
        $result = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        static::assertIsArray($result);

        return $result;
    }
}
