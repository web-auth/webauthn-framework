<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Assertion;

use const JSON_THROW_ON_ERROR;
use ParagonIE\ConstantTime\Base64UrlSafe;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\Bundle\Service\AbstractWebauthnOptionsBuilder;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\Tests\Bundle\Functional\OptionsScopeAppKernel;
use Webauthn\Tests\Bundle\Functional\PublicKeyCredentialSourceRepository;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * A challenge issued by one endpoint cannot be redeemed at the result endpoint of another one (GHSA-g9ff-w9h6-7ff3).
 *
 * The firewall requires user verification (see `config-options-scope.yml`). The security key of the fixture user
 * `admin` (user handle `foo`) is held by someone who does not know its PIN, so its assertions only carry the user
 * presence flag unless stated otherwise.
 *
 * @internal
 */
final class OptionsScopeTest extends WebauthnTestCase
{
    private const ORIGIN = 'https://localhost';

    #[Test]
    public function theOptionsScopeKernelUsesPathsSpecificToTheCheckout(): void
    {
        $kernel = new OptionsScopeAppKernel('test');
        $otherEnvironment = new OptionsScopeAppKernel('test_other');
        $directory = sys_get_temp_dir() . '/webauthn-options-scope/' . hash('sha256', $kernel->getProjectDir());

        static::assertSame($directory . '/cache/test', $kernel->getCacheDir());
        static::assertSame($directory . '/cache/test_other', $otherEnvironment->getCacheDir());
        static::assertSame($directory . '/logs', $kernel->getLogDir());
    }

    #[Test]
    public function theFirewallRefusesAChallengeIssuedByTheHelpers(): void
    {
        $client = $this->createHttpsClient();
        $securityKey = $this->registerSecurityKeyOfAdmin();
        $challenge = random_bytes(32);
        $this->storeOptions($client, Item::create(PublicKeyCredentialRequestOptions::create($challenge, 'localhost'), null)
            ->withScope(AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE));

        $this->postJson($client, '/api/login', $securityKey->getAssertion(Base64UrlSafe::encodeUnpadded($challenge), self::ORIGIN, true));

        static::assertResponseStatusCodeSame(401);
        static::assertSame(
            '{"status":"error","errorMessage":"The options were not issued by this firewall."}',
            $client->getResponse()
                ->getContent()
        );
    }

    #[Test]
    public function theFirewallAcceptsAVerifiedAssertionOnItsOwnChallenge(): void
    {
        $client = $this->createHttpsClient();
        $securityKey = $this->registerSecurityKeyOfAdmin();

        $challenge = $this->fetchChallenge($client, '/api/login/options');
        $this->postJson($client, '/api/login', $securityKey->getAssertion($challenge, self::ORIGIN, true));

        static::assertResponseIsSuccessful();
        static::assertSame(
            '{"status":"ok","errorMessage":"","userIdentifier":"admin"}',
            $client->getResponse()
                ->getContent()
        );
    }

    #[Test]
    #[DataProvider('ordinaryAssertionEndpoints')]
    public function ordinaryAssertionRefusesMarkedOptionsEvenUnderItsOwnScope(string $endpoint, string $scope, int $status): void
    {
        $client = $this->createHttpsClient();
        $securityKey = $this->registerSecurityKeyOfAdmin();
        $challenge = random_bytes(32);
        $this->storeOptions($client, Item::create(PublicKeyCredentialRequestOptions::create($challenge, 'localhost'), null)
            ->withScope($scope)->withSpc(SpcCeremonyFixture::context(self::ORIGIN)));

        $this->postJson($client, $endpoint, $securityKey->getAssertion(Base64UrlSafe::encodeUnpadded($challenge), self::ORIGIN, true));
        static::assertResponseStatusCodeSame($status);
        static::assertStringContainsString('The options were not issued by this', (string) $client->getResponse()->getContent());
    }

    public static function ordinaryAssertionEndpoints(): iterable
    {
        yield 'firewall' => ['/api/login', 'firewall.main', 401];
    }

    protected static function getKernelClass(): string
    {
        return OptionsScopeAppKernel::class;
    }

    private function createHttpsClient(): KernelBrowser
    {
        return static::createClient([], [
            'HTTPS' => 'on',
        ]);
    }

    private function registerSecurityKeyOfAdmin(): SecurityKey
    {
        $securityKey = new SecurityKey('localhost');
        static::getContainer()->get(PublicKeyCredentialSourceRepository::class)
            ->saveCredentialRecord($securityKey->credentialRecordFor('foo'));

        return $securityKey;
    }

    /**
     * Stores the item in the session of the client, as the options helpers of the application would.
     */
    private function storeOptions(KernelBrowser $client, Item $item): void
    {
        $stack = static::getContainer()->get(RequestStack::class);
        $request = new Request();
        $session = static::getContainer()->get('session.factory')->createSession();
        $request->setSession($session);
        $stack->push($request);
        try {
            (new SessionStorage($stack))->store($item);
        } finally {
            $stack->pop();
        }
        $session->save();
        $client->getCookieJar()->set(new Cookie($session->getName(), $session->getId()));
    }

    private function fetchChallenge(KernelBrowser $client, string $optionsPath): string
    {
        $this->postJson($client, $optionsPath, '{"username":"admin"}');
        static::assertResponseIsSuccessful();
        $options = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        static::assertIsArray($options);
        static::assertIsString($options['challenge'] ?? null);

        return $options['challenge'];
    }

    private function postJson(KernelBrowser $client, string $path, string $body): void
    {
        $client->request(Request::METHOD_POST, $path, [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_HOST' => 'localhost',
            'HTTPS' => 'on',
        ], $body);
    }
}
