<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Firewall;

use function bin2hex;
use function json_decode;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use function random_bytes;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Webauthn\Tests\Bundle\Functional\Attestation\SoftwarePasskey;
use Webauthn\Tests\Bundle\Functional\ChainedUserProvidersAppKernel;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialUserEntityRepository;
use Webauthn\Tests\Bundle\Functional\User;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * The user provider of the "main" firewall is a chain that asks the "staff" in-memory provider first. It knows the
 * "operator" account, which has no user entity, and compares usernames without their case. A registration signs in the
 * user its provider returns for the new username: a username the provider already knows is taken, even when the user
 * entity repository reports it free, or the visitor would be signed in as the existing account.
 *
 * @internal
 */
final class ChainedUserProvidersTest extends WebauthnTestCase
{
    #[Test]
    #[TestWith(['operator'])]
    #[TestWith(['Operator'])]
    public function theFirewallRefusesAUsernameItsUserProviderAlreadyKnows(string $username): void
    {
        $client = $this->createClientWithoutUserEntity($username);
        $passkey = new SoftwarePasskey();

        $options = $this->post($client, '/api/register/options', $this->body($username));
        $result = $this->post($client, '/api/register', $passkey->attestation($options['challenge']));

        static::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        static::assertSame('The username already exists', $result['errorMessage']);
        $this->assertNothingIsRegistered($client, $username, $passkey);
    }

    #[Test]
    #[TestWith(['operator'])]
    #[TestWith(['Operator'])]
    public function aWebauthnPassportRefusesAUsernameItsUserLoaderAlreadyKnows(string $username): void
    {
        $client = $this->createClientWithoutUserEntity($username);
        $passkey = new SoftwarePasskey();

        $options = $this->post($client, '/api/register/options', $this->body($username));
        $this->submitToTheCustomAuthenticator($client, $passkey->attestation($options['challenge']));

        static::assertResponseRedirects('/login');
        $this->assertNothingIsRegistered($client, $username, $passkey);
    }

    #[Test]
    public function theFirewallRegistersAUsernameItsUserProviderDoesNotKnow(): void
    {
        $username = 'visitor-' . bin2hex(random_bytes(4));
        $client = $this->createClientWithoutUserEntity($username);
        $passkey = new SoftwarePasskey();

        $options = $this->post($client, '/api/register/options', $this->body($username));
        $result = $this->post($client, '/api/register', $passkey->attestation($options['challenge']));

        static::assertResponseIsSuccessful();
        static::assertSame('ok', $result['status']);
        $this->assertTheVisitorIsSignedInAsTheNewUser($client, $username, $passkey);
    }

    #[Test]
    public function aWebauthnPassportRegistersAUsernameItsUserLoaderDoesNotKnow(): void
    {
        $username = 'visitor-' . bin2hex(random_bytes(4));
        $client = $this->createClientWithoutUserEntity($username);
        $passkey = new SoftwarePasskey();

        $options = $this->post($client, '/api/register/options', $this->body($username));
        $this->submitToTheCustomAuthenticator($client, $passkey->attestation($options['challenge']));

        static::assertResponseIsSuccessful();
        static::assertSame('{"success":true}', $client->getResponse()->getContent());
        $this->assertTheVisitorIsSignedInAsTheNewUser($client, $username, $passkey);
    }

    protected static function getKernelClass(): string
    {
        return ChainedUserProvidersAppKernel::class;
    }

    /**
     * The kernel is not rebooted between two requests, so that the repositories read after a request are the ones that
     * request wrote to.
     */
    private function createClientWithoutUserEntity(string $username): KernelBrowser
    {
        $client = static::createClient([], [
            'HTTPS' => 'on',
        ]);
        $client->disableReboot();
        static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->ensureUserDoesNotExist($username);

        return $client;
    }

    private function body(string $username): string
    {
        return json_encode([
            'username' => $username,
        ], JSON_THROW_ON_ERROR);
    }

    private function submitToTheCustomAuthenticator(KernelBrowser $client, string $response): void
    {
        $crawler = $client->request(Request::METHOD_GET, '/login');
        $client->submit($crawler->selectButton('login')->form(), [
            '_assertion' => $response,
        ]);
    }

    private function assertNothingIsRegistered(KernelBrowser $client, string $username, SoftwarePasskey $passkey): void
    {
        static::assertNull(
            static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->findOneByUsername($username)
        );
        static::assertNull(
            static::getContainer()->get(PublicKeyCredentialSourceRepository::class)->findOneByCredentialId(
                $passkey->credentialId
            )
        );
        static::assertFalse($client->getRequest()->getSession()->has('_security_main'));
        $client->request(Request::METHOD_GET, '/admin');
        static::assertResponseStatusCodeSame(Response::HTTP_FOUND);
    }

    private function assertTheVisitorIsSignedInAsTheNewUser(
        KernelBrowser $client,
        string $username,
        SoftwarePasskey $passkey
    ): void {
        $userEntity = static::getContainer()->get(PublicKeyCredentialUserEntityRepository::class)->findOneByUsername(
            $username
        );
        static::assertInstanceOf(User::class, $userEntity);
        static::assertSame(
            $userEntity->id,
            static::getContainer()->get(PublicKeyCredentialSourceRepository::class)->findOneByCredentialId(
                $passkey->credentialId
            )?->userHandle
        );
        $token = unserialize((string) $client->getRequest()->getSession()->get('_security_main'));
        static::assertInstanceOf(TokenInterface::class, $token);
        static::assertInstanceOf(User::class, $token->getUser());
        static::assertSame($username, $token->getUserIdentifier());
        $client->request(Request::METHOD_GET, '/admin');
        static::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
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
