<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DataCollector;

use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\DataCollector\DataCollector;
use Symfony\Component\Serializer\Encoder\JsonEncode;
use Symfony\Component\Serializer\Encoder\JsonEncoder;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\VarDumper\Cloner\Data;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Throwable;
use Webauthn\Event\AuthenticatorAssertionResponseValidationFailedEvent;
use Webauthn\Event\AuthenticatorAssertionResponseValidationSucceededEvent;
use Webauthn\Event\AuthenticatorAttestationResponseValidationFailedEvent;
use Webauthn\Event\AuthenticatorAttestationResponseValidationSucceededEvent;

class WebauthnCollector extends DataCollector implements EventSubscriberInterface
{
    /**
     * @var array<mixed>
     */
    private array $authenticatorAttestationResponseValidationSucceeded = [];

    /**
     * @var array<mixed>
     */
    private array $authenticatorAttestationResponseValidationFailed = [];

    /**
     * @var array<mixed>
     */
    private array $authenticatorAssertionResponseValidationSucceeded = [];

    /**
     * @var array<mixed>
     */
    private array $authenticatorAssertionResponseValidationFailed = [];

    public function __construct(
        private readonly SerializerInterface $serializer
    ) {
    }

    public function collect(Request $request, Response $response, ?Throwable $exception = null): void
    {
        $this->data = [
            'authenticatorAttestationResponseValidationSucceeded' => $this->authenticatorAttestationResponseValidationSucceeded,
            'authenticatorAttestationResponseValidationFailed' => $this->authenticatorAttestationResponseValidationFailed,
            'authenticatorAssertionResponseValidationSucceeded' => $this->authenticatorAssertionResponseValidationSucceeded,
            'authenticatorAssertionResponseValidationFailed' => $this->authenticatorAssertionResponseValidationFailed,
        ];
    }

    /**
     * @return array<string, mixed>|Data
     */
    public function getData(): array|Data
    {
        /** @var array<string, mixed>|Data $data */
        $data = $this->data;
        return $data;
    }

    public function getName(): string
    {
        return 'webauthn_collector';
    }

    public function reset(): void
    {
        $this->data = [];
    }

    /**
     * @return array<string, string|array{0: string, 1: int}|list<array{0: string, 1?: int}>>
     */
    public static function getSubscribedEvents(): array
    {
        return [
            AuthenticatorAttestationResponseValidationSucceededEvent::class => 'addAuthenticatorAttestationResponseValidationSucceeded',
            AuthenticatorAttestationResponseValidationFailedEvent::class => 'addAuthenticatorAttestationResponseValidationFailed',
            AuthenticatorAssertionResponseValidationSucceededEvent::class => 'addAuthenticatorAssertionResponseValidationSucceeded',
            AuthenticatorAssertionResponseValidationFailedEvent::class => 'addAuthenticatorAssertionResponseValidationFailed',
        ];
    }

    public function addAuthenticatorAttestationResponseValidationSucceeded(
        AuthenticatorAttestationResponseValidationSucceededEvent $event
    ): void {
        $cloner = new VarCloner();
        $this->authenticatorAttestationResponseValidationSucceeded[] = [
            'attestation_response' => $cloner->cloneVar($event->authenticatorAttestationResponse),
            'options' => $cloner->cloneVar($event->publicKeyCredentialCreationOptions),
            'options_json' => $this->serializer->serialize(
                $event->publicKeyCredentialCreationOptions,
                JsonEncoder::FORMAT,
                [
                    AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
                    JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT,
                ]
            ),
            'credential_source' => $cloner->cloneVar($event->credentialRecord),
        ];
    }

    public function addAuthenticatorAttestationResponseValidationFailed(
        AuthenticatorAttestationResponseValidationFailedEvent $event
    ): void {
        $cloner = new VarCloner();
        $this->authenticatorAttestationResponseValidationFailed[] = [
            'attestation_response' => $cloner->cloneVar($event->authenticatorAttestationResponse),
            'options' => $cloner->cloneVar($event->publicKeyCredentialCreationOptions),
            'options_json' => $this->serializer->serialize(
                $event->publicKeyCredentialCreationOptions,
                JsonEncoder::FORMAT,
                [
                    AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
                    JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT,
                ]
            ),
            'exception' => $cloner->cloneVar($event->throwable),
        ];
    }

    public function addAuthenticatorAssertionResponseValidationSucceeded(
        AuthenticatorAssertionResponseValidationSucceededEvent $event
    ): void {
        $cloner = new VarCloner();
        $this->authenticatorAssertionResponseValidationSucceeded[] = [
            'user_handle' => $cloner->cloneVar($event->userHandle),
            'credential_id' => $cloner->cloneVar($event->credentialRecord->publicKeyCredentialId),
            'assertion_response' => $cloner->cloneVar($event->authenticatorAssertionResponse),
            'options' => $cloner->cloneVar($event->publicKeyCredentialRequestOptions),
            'options_json' => $this->serializer->serialize(
                $event->publicKeyCredentialRequestOptions,
                JsonEncoder::FORMAT,
                [
                    AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
                    JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT,
                ]
            ),
            'credential_source' => $cloner->cloneVar($event->credentialRecord),
        ];
    }

    public function addAuthenticatorAssertionResponseValidationFailed(
        AuthenticatorAssertionResponseValidationFailedEvent $event
    ): void {
        $cloner = new VarCloner();
        $this->authenticatorAssertionResponseValidationFailed[] = [
            'user_handle' => $cloner->cloneVar($event->userHandle),
            'credential_id' => $cloner->cloneVar($event->credentialRecord->publicKeyCredentialId),
            'assertion_response' => $cloner->cloneVar($event->authenticatorAssertionResponse),
            'options' => $cloner->cloneVar($event->publicKeyCredentialRequestOptions),
            'options_json' => $this->serializer->serialize(
                $event->publicKeyCredentialRequestOptions,
                JsonEncoder::FORMAT,
                [
                    AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
                    JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT,
                ]
            ),
            'exception' => $cloner->cloneVar($event->throwable),
        ];
    }
}
