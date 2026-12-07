<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\DataCollector;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\Bundle\DataCollector\WebauthnCollector;
use Webauthn\Bundle\Event\PublicKeyCredentialCreationOptionsCreatedEvent;
use Webauthn\Bundle\Event\PublicKeyCredentialRequestOptionsCreatedEvent;
use Webauthn\Event\AuthenticatorAssertionResponseValidationFailedEvent;
use Webauthn\Event\AuthenticatorAssertionResponseValidationSucceededEvent;
use Webauthn\Event\AuthenticatorAttestationResponseValidationFailedEvent;
use Webauthn\Event\AuthenticatorAttestationResponseValidationSucceededEvent;

/**
 * The collector listens to each ceremony event with the method that records it, at the default priority, whatever
 * the form its subscription map uses.
 *
 * @internal
 */
final class WebauthnCollectorTest extends TestCase
{
    #[Test]
    #[DataProvider('subscriptions')]
    public function theCollectorListensToEachCeremonyEvent(string $eventName, string $method): void
    {
        $collector = new WebauthnCollector(static::createStub(SerializerInterface::class));
        $dispatcher = new EventDispatcher();
        $dispatcher->addSubscriber($collector);

        static::assertSame([[$collector, $method]], $dispatcher->getListeners($eventName));
        static::assertSame(0, $dispatcher->getListenerPriority($eventName, [$collector, $method]));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function subscriptions(): iterable
    {
        yield 'creation options' => [
            PublicKeyCredentialCreationOptionsCreatedEvent::class,
            'addPublicKeyCredentialCreationOptions',
        ];
        yield 'request options' => [
            PublicKeyCredentialRequestOptionsCreatedEvent::class,
            'addPublicKeyCredentialRequestOptions',
        ];
        yield 'attestation succeeded' => [
            AuthenticatorAttestationResponseValidationSucceededEvent::class,
            'addAuthenticatorAttestationResponseValidationSucceeded',
        ];
        yield 'attestation failed' => [
            AuthenticatorAttestationResponseValidationFailedEvent::class,
            'addAuthenticatorAttestationResponseValidationFailed',
        ];
        yield 'assertion succeeded' => [
            AuthenticatorAssertionResponseValidationSucceededEvent::class,
            'addAuthenticatorAssertionResponseValidationSucceeded',
        ];
        yield 'assertion failed' => [
            AuthenticatorAssertionResponseValidationFailedEvent::class,
            'addAuthenticatorAssertionResponseValidationFailed',
        ];
    }
}
