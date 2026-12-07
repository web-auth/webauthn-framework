<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Controller;

use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\Bundle\CredentialOptionsBuilder\PublicKeyCredentialCreationOptionsBuilder;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Guesser\UserEntityGuesser;
use Webauthn\Bundle\Security\Handler\CreationOptionsHandler;
use Webauthn\Bundle\Security\Handler\FailureHandler;
use Webauthn\Bundle\Security\Handler\SuccessHandler;
use Webauthn\Bundle\Security\Storage\OptionsStorage;

final readonly class AttestationControllerFactory
{
    public function __construct(
        private OptionsStorage $optionStorage,
        private SerializerInterface $serializer,
        private AuthenticatorAttestationResponseValidator $attestationResponseValidator,
        private CredentialRecordRepositoryInterface $publicKeyCredentialSourceRepository
    ) {
    }

    public function createRequestController(
        PublicKeyCredentialCreationOptionsBuilder $optionsBuilder,
        UserEntityGuesser $userEntityGuesser,
        CreationOptionsHandler $creationOptionsHandler,
        FailureHandler|AuthenticationFailureHandlerInterface $failureHandler,
        bool $hideExistingExcludedCredentials = false,
        ?string $optionsScope = null,
    ): AttestationRequestController {
        return new AttestationRequestController(
            $optionsBuilder,
            $userEntityGuesser,
            $this->optionStorage,
            $creationOptionsHandler,
            $failureHandler,
            $hideExistingExcludedCredentials,
            $optionsScope,
        );
    }

    public function createResponseController(
        SuccessHandler $successHandler,
        FailureHandler|AuthenticationFailureHandlerInterface $failureHandler,
        null|AuthenticatorAttestationResponseValidator $attestationResponseValidator = null,
        ?string $optionsScope = null,
    ): AttestationResponseController {
        return new AttestationResponseController(
            $this->serializer,
            $attestationResponseValidator ?? $this->attestationResponseValidator,
            $this->publicKeyCredentialSourceRepository,
            $this->optionStorage,
            $successHandler,
            $failureHandler,
            $optionsScope,
        );
    }
}
