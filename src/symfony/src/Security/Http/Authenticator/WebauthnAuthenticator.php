<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Http\Authenticator;

use function ord;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationSuccessHandlerInterface;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Serializer\Encoder\JsonEncoder;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorData;
use Webauthn\Bundle\Exception\HttpNotImplementedException;
use Webauthn\Bundle\Exception\MissingFeatureException;
use Webauthn\Bundle\Exception\MissingUserEntityException;
use Webauthn\Bundle\Repository\CanRegisterUserEntity;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CanSaveCredentialSource;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Token\WebauthnToken;
use Webauthn\Bundle\Security\Http\Authenticator\Passport\Credentials\WebauthnCredentials;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\WebauthnFirewallConfig;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\Exception\InvalidDataException;
use Webauthn\MetadataService\CanLogData;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialSource;
use Webauthn\PublicKeyCredentialUserEntity;

final class WebauthnAuthenticator implements AuthenticatorInterface, InteractiveAuthenticatorInterface, CanLogData
{
    private LoggerInterface $logger;

    /**
     * @param UserProviderInterface<UserInterface> $userProvider
     */
    public function __construct(
        private readonly WebauthnFirewallConfig $firewallConfig,
        private readonly UserProviderInterface $userProvider,
        private readonly AuthenticationSuccessHandlerInterface $successHandler,
        private readonly AuthenticationFailureHandlerInterface $failureHandler,
        private readonly OptionsStorage $optionsStorage,
        private readonly CredentialRecordRepositoryInterface $publicKeyCredentialSourceRepository,
        private readonly PublicKeyCredentialUserEntityRepositoryInterface $credentialUserEntityRepository,
        private readonly SerializerInterface $publicKeyCredentialLoader,
        private readonly AuthenticatorAssertionResponseValidator $assertionResponseValidator,
        private readonly AuthenticatorAttestationResponseValidator $attestationResponseValidator,
        private readonly ?string $optionsScope = null,
    ) {
        $this->logger = new NullLogger();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function supports(Request $request): bool
    {
        if ($request->getMethod() !== Request::METHOD_POST) {
            return false;
        }
        if ($this->firewallConfig->isAuthenticationEnabled() && $this->firewallConfig->isAuthenticationResultPathRequest(
            $request
        )) {
            return true;
        }
        if ($this->firewallConfig->isRegistrationEnabled() && $this->firewallConfig->isRegistrationResultPathRequest(
            $request
        )) {
            return true;
        }
        return false;
    }

    public function authenticate(Request $request): Passport
    {
        if ($this->firewallConfig->isAuthenticationResultPathRequest($request)) {
            return $this->processWithAssertion($request);
        }
        return $this->processWithAttestation($request);
    }

    /**
     * The RFU flags are read from the raw flags byte instead of the deprecated AuthenticatorData accessors, so that the
     * deprecated WebauthnToken arguments keep receiving the very same values without emitting a deprecation notice.
     */
    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $credentialsBadge = $passport->getBadge(WebauthnCredentials::class);
        $credentialsBadge instanceof WebauthnCredentials || throw InvalidDataException::create(
            $credentialsBadge,
            'Invalid credentials'
        );
        $userBadge = $passport->getBadge(UserBadge::class);
        $userBadge instanceof UserBadge || throw InvalidDataException::create($userBadge, 'Invalid user');
        $response = $credentialsBadge->getAuthenticatorResponse();
        if ($response instanceof AuthenticatorAssertionResponse) {
            $authData = $response->authenticatorData;
        } elseif ($response instanceof AuthenticatorAttestationResponse) {
            $authData = $response->attestationObject->authData;
        } else {
            throw InvalidDataException::create($response, 'Invalid response type');
        }
        $userEntity = $credentialsBadge->getPublicKeyCredentialUserEntity();
        $userEntity !== null || throw new MissingUserEntityException('The user entity is missing');
        $flags = ord($authData->flags);
        $token = new WebauthnToken(
            $userEntity,
            $credentialsBadge->getPublicKeyCredentialOptions(),
            $credentialsBadge->getPublicKeyCredentialSource()
                ->getPublicKeyCredentialDescriptor(),
            $authData->isUserPresent(),
            $authData->isUserVerified(),
            $flags & AuthenticatorData::FLAG_RFU1,
            $flags & AuthenticatorData::FLAG_RFU2,
            $authData->signCount,
            $authData->extensions,
            $credentialsBadge->getFirewallName(),
            $userBadge->getUser()
                ->getRoles(),
            $authData->isBackupEligible(),
            $authData->isBackedUp(),
        );
        $token->setUser($userBadge->getUser());
        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        $this->logger->info('User has been authenticated successfully with Webauthn.', [
            'path' => $request->getPathInfo(),
            'method' => $request->getMethod(),
            'firewallName' => $firewallName,
            'identifier' => $token->getUserIdentifier(),
        ]);
        return $this->successHandler->onAuthenticationSuccess($request, $token);
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        $this->logger->info('Webauthn authentication request failed.', [
            'path' => $request->getPathInfo(),
            'method' => $request->getMethod(),
            'exception' => $exception,
        ]);
        return $this->failureHandler->onAuthenticationFailure($request, $exception);
    }

    public function isInteractive(): bool
    {
        return true;
    }

    private function processWithAssertion(Request $request): Passport
    {
        try {
            $format = $request->getContentTypeFormat();
            $format === 'json' || throw InvalidDataException::create($format, 'Only JSON content type allowed');
            $content = $request->getContent();
            $publicKeyCredential = $this->publicKeyCredentialLoader->deserialize(
                $content,
                PublicKeyCredential::class,
                JsonEncoder::FORMAT
            );
            $response = $publicKeyCredential->response;
            $response instanceof AuthenticatorAssertionResponse || throw InvalidDataException::create(
                $response,
                'Invalid response'
            );
            $data = $this->optionsStorage->get($response->clientDataJSON->challenge);
            $data->isRedeemableBy($this->optionsScope) || throw InvalidDataException::create(
                $data->getScope(),
                'The options were not issued by this firewall.'
            );
            $publicKeyCredentialRequestOptions = $data->getPublicKeyCredentialOptions();
            $publicKeyCredentialRequestOptions instanceof PublicKeyCredentialRequestOptions || throw InvalidDataException::create(
                $publicKeyCredentialRequestOptions,
                'Invalid data'
            );
            $userEntity = $data->getPublicKeyCredentialUserEntity();

            $publicKeyCredentialSource = $this->publicKeyCredentialSourceRepository->findOneByCredentialId(
                $publicKeyCredential->rawId
            );
            $publicKeyCredentialSource !== null || throw AuthenticatorResponseVerificationException::create(
                'The credential ID is invalid.'
            );
            $publicKeyCredentialSource = $this->assertionResponseValidator->check(
                $publicKeyCredentialSource,
                $response,
                $publicKeyCredentialRequestOptions,
                $request->getHost(),
                $userEntity?->id
            );
            $this->saveCredential($publicKeyCredentialSource);
            $userEntity = $this->credentialUserEntityRepository->findOneByUserHandle(
                $publicKeyCredentialSource->userHandle
            );
            $userEntity instanceof PublicKeyCredentialUserEntity || throw InvalidDataException::create(
                $userEntity,
                'Invalid user entity'
            );
            $credentials = new WebauthnCredentials(
                $response,
                $publicKeyCredentialRequestOptions,
                $userEntity,
                $publicKeyCredentialSource,
                $this->firewallConfig->getFirewallName()
            );
            $userBadge = new UserBadge($userEntity->name, $this->userProvider->loadUserByIdentifier(...));
            return new Passport($userBadge, $credentials, [new RememberMeBadge()]);
        } catch (Throwable $e) {
            throw new AuthenticationException($e->getMessage(), $e->getCode(), $e);
        }
    }

    private function processWithAttestation(Request $request): Passport
    {
        try {
            if (! $this->credentialUserEntityRepository instanceof CanRegisterUserEntity) {
                throw MissingFeatureException::create('Unable to register the user.');
            }
            if (! $this->publicKeyCredentialSourceRepository instanceof CanSaveCredentialRecord
                && ! $this->publicKeyCredentialSourceRepository instanceof CanSaveCredentialSource) {
                throw MissingFeatureException::create('Unable to register the credential.');
            }
            $format = $request->getContentTypeFormat();
            $format === 'json' || throw InvalidDataException::create($format, 'Only JSON content type allowed');
            $content = $request->getContent();
            $publicKeyCredential = $this->publicKeyCredentialLoader->deserialize(
                $content,
                PublicKeyCredential::class,
                JsonEncoder::FORMAT
            );
            $response = $publicKeyCredential->response;
            $response instanceof AuthenticatorAttestationResponse || throw InvalidDataException::create(
                $response,
                'Invalid response'
            );
            $storedData = $this->optionsStorage->get($response->clientDataJSON->challenge);
            $storedData->isRedeemableBy($this->optionsScope) || throw InvalidDataException::create(
                $storedData->getScope(),
                'The options were not issued by this firewall.'
            );
            $publicKeyCredentialCreationOptions = $storedData->getPublicKeyCredentialOptions();
            $publicKeyCredentialCreationOptions instanceof PublicKeyCredentialCreationOptions || throw InvalidDataException::create(
                $publicKeyCredentialCreationOptions,
                'Unable to find the public key credential creation options'
            );
            $userEntity = $storedData->getPublicKeyCredentialUserEntity();
            $userEntity !== null || throw InvalidDataException::create(
                $userEntity,
                'Unable to find the public key credential user entity'
            );
            $credentialSource = $this->attestationResponseValidator->check(
                $response,
                $publicKeyCredentialCreationOptions,
                $request->getHost()
            );
            if ($this->credentialUserEntityRepository->findOneByUsername($userEntity->name) !== null
                || $this->isKnownToUserProvider($userEntity->name)) {
                throw InvalidDataException::create($userEntity, 'The username already exists');
            }
            if ($this->publicKeyCredentialSourceRepository->findOneByCredentialId(
                $credentialSource->publicKeyCredentialId
            ) !== null) {
                throw InvalidDataException::create($credentialSource, 'The credentials already exists');
            }
            $this->credentialUserEntityRepository->saveUserEntity($userEntity);
            $this->saveCredential($credentialSource);
            $credentials = new WebauthnCredentials(
                $response,
                $publicKeyCredentialCreationOptions,
                $userEntity,
                $credentialSource,
                $this->firewallConfig->getFirewallName()
            );
            $userBadge = new UserBadge($userEntity->name, $this->userProvider->loadUserByIdentifier(...));
            return new Passport($userBadge, $credentials, [new RememberMeBadge()]);
        } catch (Throwable $e) {
            if ($e instanceof MissingFeatureException) {
                throw new HttpNotImplementedException($e->getMessage(), $e);
            }
            throw new AuthenticationException($e->getMessage(), $e->getCode(), $e);
        }
    }

    /**
     * A registration signs in the user that the user provider of the firewall returns for the new username. When that
     * provider already knows the username, the user it returns is an existing account and not the one being created,
     * even if the user entity repository reports the username free: the provider may know more accounts than the
     * repository (a chain of providers for instance) or compare usernames differently. Such a username is taken.
     */
    private function isKnownToUserProvider(string $username): bool
    {
        try {
            $this->userProvider->loadUserByIdentifier($username);
        } catch (UserNotFoundException) {
            return false;
        }

        return true;
    }

    private function saveCredential(CredentialRecord $credentialRecord): void
    {
        if ($this->publicKeyCredentialSourceRepository instanceof CanSaveCredentialRecord) {
            $this->publicKeyCredentialSourceRepository->saveCredentialRecord($credentialRecord);
            return;
        }
        if ($this->publicKeyCredentialSourceRepository instanceof CanSaveCredentialSource) {
            $this->publicKeyCredentialSourceRepository->saveCredentialSource(
                PublicKeyCredentialSource::fromCredentialRecord($credentialRecord)
            );
        }
    }
}
