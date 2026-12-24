<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional\Firewall;

use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\Bundle\Controller\AllowedOriginsController;
use Webauthn\Tests\Bundle\Functional\SpcAppKernel;
use Webauthn\Tests\Bundle\Functional\WebauthnTestCase;

/**
 * @internal
 */
final class AllowedOriginsTest extends WebauthnTestCase
{
    #[Test]
    public function allowedOriginsAreAvailable(): void
    {
        // Given
        $client = static::createClient(server: [
            'HTTPS' => 'on',
        ]);

        // When
        $client->request(Request::METHOD_GET, '/.well-known/webauthn');

        // Then
        static::assertResponseIsSuccessful();
        static::assertSame(
            '{"origins":["https:\/\/localhost","https:\/\/localhost:8443","https:\/\/bar.acme","https:\/\/webauthn.spomky-labs.com","https:\/\/spomky-webauthn.herokuapp.com"]}',
            $client->getResponse()
                ->getContent()
        );
    }

    #[Test]
    #[DataProvider('publicationRoutes')]
    public function appliesHostSpecificPublicationWithTheExpectedRoutePriority(string $environment, string $host, ?array $origins, ?string $route): void
    {
        $kernel = new SpcAppKernel($environment);
        try {
            $client = new KernelBrowser($kernel);
            $client->request(Request::METHOD_GET, 'https://' . $host . '/.well-known/webauthn');

            static::assertSame($origins === null ? 404 : 200, $client->getResponse()->getStatusCode());
            if ($origins !== null) {
                static::assertSame($route, $client->getRequest()->attributes->get('_route'));
                static::assertSame('application/json', $client->getResponse()->headers->get('Content-Type'));
                $document = json_decode((string) $client->getResponse()->getContent(), flags: JSON_THROW_ON_ERROR);
                static::assertIsArray($document->origins);
                static::assertSame($origins, $document->origins);
            }
        } finally {
            $kernel->shutdown();
        }
    }

    public static function publicationRoutes(): iterable
    {
        $bundle = ['https://published.example.test'];
        $custom = ['https://checkout.example.test'];
        $bundleRoute = AllowedOriginsController::class;
        $customRoute = 'test.spc.custom_origin_document';
        foreach (['payment.example.test', 'other.example.test'] as $host) {
            yield 'no route on ' . $host => ['spc_routes_none', $host, null, null];
            yield 'bundle only on ' . $host => ['spc_routes_bundle', $host, $bundle, $bundleRoute];
        }
        yield 'custom route on payment host' => ['spc_routes_custom', 'payment.example.test', $custom, $customRoute];
        yield 'custom route omitted on other host' => ['spc_routes_custom', 'other.example.test', null, null];
        yield 'custom route loaded first wins' => ['spc_routes_both', 'payment.example.test', $custom, $customRoute];
        yield 'bundle route serves other host' => ['spc_routes_both', 'other.example.test', $bundle, $bundleRoute];
        yield 'bundle wins when first at equal priority' => ['spc_routes_control', 'payment.example.test', $bundle, $bundleRoute];
    }
}
