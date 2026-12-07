<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Handler;

use function array_map;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ReflectionNamedType;
use RuntimeException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;
use Webauthn\Bundle\Security\Handler\DefaultFailureHandler as FirewallFailureHandler;
use Webauthn\Bundle\Security\Handler\FailureHandler;
use Webauthn\Bundle\Service\DefaultFailureHandler as ControllerFailureHandler;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * 5.x passed the credential, the options and the user entity to FailureHandler::onFailure() as arguments the
 * interface only listed in its docblock. They are real arguments of the interface, so every implementation declares
 * them.
 *
 * @internal
 */
final class FailureHandlerArgumentsTest extends TestCase
{
    /**
     * @param class-string<FailureHandler> $class
     */
    #[Test]
    #[DataProvider('failureHandlers')]
    public function theCeremonyIsPassedToTheFailureHandler(string $class): void
    {
        $method = new ReflectionMethod($class, 'onFailure');

        static::assertSame(
            ['request', 'exception', 'publicKeyCredential', 'publicKeyCredentialOptions', 'userEntity'],
            array_map(static fn ($parameter): string => $parameter->getName(), $method->getParameters())
        );
        static::assertSame(
            [
                Request::class,
                '?' . Throwable::class,
                '?' . PublicKeyCredential::class,
                '?' . PublicKeyCredentialOptions::class,
                '?' . PublicKeyCredentialUserEntity::class,
            ],
            array_map(static function ($parameter): string {
                $type = $parameter->getType();
                static::assertInstanceOf(ReflectionNamedType::class, $type);

                return ($type->allowsNull() ? '?' : '') . $type->getName();
            }, $method->getParameters())
        );
    }

    /**
     * @return iterable<string, array{class-string<FailureHandler>}>
     */
    public static function failureHandlers(): iterable
    {
        yield 'interface' => [FailureHandler::class];
        yield 'default handler of the controllers' => [ControllerFailureHandler::class];
        yield 'default handler of the firewall' => [FirewallFailureHandler::class];
    }

    #[Test]
    public function theDefaultHandlerOfTheControllersStillReportsTheError(): void
    {
        $response = (new ControllerFailureHandler())->onFailure(
            Request::create('/'),
            new RuntimeException('Invalid origin.')
        );

        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertSame('{"status":"error","errorMessage":"Invalid origin."}', $response->getContent());
    }

    #[Test]
    public function theDefaultHandlerOfTheFirewallStillReportsTheError(): void
    {
        $response = (new FirewallFailureHandler())->onFailure(Request::create('/'));

        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        static::assertSame('{"status":"error","errorMessage":"Authentication failed"}', $response->getContent());
    }
}
