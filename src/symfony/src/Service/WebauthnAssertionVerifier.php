<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use function assert;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorResponse;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CanSaveCredentialSource;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Counter\CounterChecker;
use Webauthn\CredentialRecord;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialSource;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Verifies the {@see AuthenticatorAssertionResponse} produced at the end of an
 * authentication ceremony, returned by
 * {@see WebauthnResponseVerifier::forAssertion()}.
 *
 * The credential record matching the response's `rawId` is fetched from the
 * autowired {@see CredentialRecordRepositoryInterface} and updated in place by
 * the underlying validator (counter, backup state, `uvInitialized`). The updated
 * record is then saved, SPC payments included, when that repository implements
 * {@see CanSaveCredentialRecord}. A repository without this interface is only
 * read: the application has to store the record of the result itself, otherwise
 * the next ceremony is compared with an outdated counter. The verification fails
 * when the record cannot be saved.
 *
 * Per-verifier overrides supported through fluent setters (build a fresh
 * {@see \Webauthn\CeremonyStep\CeremonyStepManager} on top of a clone of the
 * autowired factory, so the factory's global state stays unchanged):
 *
 *   - {@see self::withAllowedOrigins()} / {@see self::withAllowSubdomains()}
 *   - {@see self::withTopOriginValidator()}
 *   - {@see self::withCounterChecker()}
 *
 * Plus property-direct overrides:
 *
 *   - {@see self::withOptionsStorage()}
 *   - {@see self::withCredentialRepository()}
 */
final class WebauthnAssertionVerifier extends AbstractWebauthnVerifier
{
    private ?CounterChecker $counterCheckerOverride = null;

    public function __construct(
        SerializerInterface $serializer,
        OptionsStorage $storage,
        private readonly AuthenticatorAssertionResponseValidator $validator,
        private CredentialRecordRepositoryInterface $repository,
        private readonly CeremonyStepManagerFactory $ceremonyStepManagerFactory,
        private readonly string $rpId,
        ?ClockInterface $clock = null,
    ) {
        parent::__construct($serializer, $storage, $clock);
    }

    /**
     * Override the bundle's `CredentialRecordRepositoryInterface` for this single
     * verification (e.g. multi-tenant setups where each route reads from its own
     * credential store). The updated record is saved in this repository as well.
     */
    public function withCredentialRepository(CredentialRecordRepositoryInterface $repository): static
    {
        $clone = clone $this;
        $clone->repository = $repository;

        return $clone;
    }

    /**
     * Override the bundle's signature counter checker for this single
     * verification. Useful e.g. for a permissive admin endpoint that wants to
     * accept counter rollbacks while the rest of the application enforces strict
     * counter monotonicity.
     */
    public function withCounterChecker(CounterChecker $counterChecker): static
    {
        $clone = clone $this;
        $clone->counterCheckerOverride = $counterChecker;

        return $clone;
    }

    protected function ensureResponseMatches(AuthenticatorResponse $response): void
    {
        $response instanceof AuthenticatorAssertionResponse || throw new BadRequestHttpException(
            'The response is not an assertion response.'
        );
    }

    protected function ensureOptionsMatch(PublicKeyCredentialOptions $options): void
    {
        $options instanceof PublicKeyCredentialRequestOptions || throw new BadRequestHttpException(
            'The stored options are not request options.'
        );

        ($options->rpId ?? $this->rpId) === $this->rpId || throw new BadRequestHttpException(
            'The stored options do not match the expected Relying Party identifier.'
        );
    }

    protected function runValidation(
        Request $request,
        PublicKeyCredential $publicKeyCredential,
        AuthenticatorResponse $response,
        PublicKeyCredentialOptions $options,
        ?PublicKeyCredentialUserEntity $userEntity,
    ): CredentialRecord {
        assert($response instanceof AuthenticatorAssertionResponse);
        assert($options instanceof PublicKeyCredentialRequestOptions);

        $credentialRecord = $this->repository->findOneByCredentialId($publicKeyCredential->rawId)
            ?? throw AuthenticatorResponseVerificationException::create('The credential ID is invalid.');

        if ($this->spcCredential !== null) {
            $context = $this->spcContext ?? throw AuthenticatorResponseVerificationException::create('Missing SPC context.');
            $spcResult = $this->resolveSpcVerifier($this->configuredFactory())->verifyPayment(
                $credentialRecord,
                $this->spcCredential,
                $options,
                $request->getHost(),
                $userEntity?->id,
                $context,
            );

            $this->saveCredential($spcResult->credentialRecord);
            $this->spcResult = $spcResult;

            return $spcResult->credentialRecord;
        }

        $updatedRecord = $this->resolveValidator()
            ->check($credentialRecord, $response, $options, $request->getHost(), $userEntity?->id);
        $this->saveCredential($updatedRecord);

        return $updatedRecord;
    }

    private function saveCredential(CredentialRecord $credentialRecord): void
    {
        if ($this->repository instanceof CanSaveCredentialRecord) {
            $this->repository->saveCredentialRecord($credentialRecord);
            return;
        }
        if ($this->repository instanceof CanSaveCredentialSource) {
            $this->repository->saveCredentialSource(PublicKeyCredentialSource::fromCredentialRecord($credentialRecord));
        }
    }

    private function resolveValidator(): AuthenticatorAssertionResponseValidator
    {
        if (! $this->hasOverrides()) {
            return $this->validator;
        }

        $factory = $this->configuredFactory();
        $csm = $factory->requestCeremony($this->allowedOriginsOverride, $this->allowSubdomainsOverride);

        $scoped = new AuthenticatorAssertionResponseValidator($csm);
        $scoped->setLogger($this->logger);
        $scoped->setEventDispatcher($this->eventDispatcher);

        return $scoped;
    }

    private function configuredFactory(): CeremonyStepManagerFactory
    {
        $factory = clone $this->ceremonyStepManagerFactory;
        $this->applyTopOriginOverride($factory);
        if ($this->counterCheckerOverride !== null) {
            $factory->setCounterChecker($this->counterCheckerOverride);
        }

        return $factory;
    }

    private function hasOverrides(): bool
    {
        return $this->allowedOriginsOverride !== null
            || $this->topOriginValidatorIsOverridden
            || $this->counterCheckerOverride !== null;
    }
}
