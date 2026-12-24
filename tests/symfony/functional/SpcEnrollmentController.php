<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Throwable;
use Webauthn\AuthenticationExtensions\PaymentExtension;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Storage\CacheStorage;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;
use Webauthn\Bundle\Service\WebauthnResponseVerifier;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * Test endpoint for an already authorized fixture account and two separately scoped storage policies.
 */
final readonly class SpcEnrollmentController
{
    public const HANDLE = 'spc-enrollment-fixture';

    public function __construct(
        private WebauthnOptionsResponse $issuer,
        private WebauthnResponseVerifier $verifier,
        private CacheStorage $cache,
        private SessionStorage $session,
        private CredentialRecordRepositoryInterface&CanSaveCredentialRecord $credentials,
    ) {
    }

    public function options(Request $request, string $store, string $policy): JsonResponse
    {
        $user = PublicKeyCredentialUserEntity::create('fixture account', self::HANDLE, 'Fixture account');

        try {
            return $this->issuer->forCreation(SpcCeremonyFixture::RP_ID, $user)
                ->withSpc(SpcCeremonyFixture::context())->withScope('spc-enrollment-' . $policy)->withOptionsStorage($this->storage($store))
                ->withCredentialRepository($this->credentials)->withExtensions([PaymentExtension::register()])
                ->withAuthenticatorSelectionCriteria(AuthenticatorSelectionCriteria::create('platform', 'required', 'preferred'))
                ->build($request);
        } catch (Throwable) {
            return new JsonResponse([
                'status' => 'unavailable',
            ], 503);
        }
    }

    public function complete(Request $request, string $store, string $policy): JsonResponse
    {
        try {
            $outcome = $this->verifier->forAttestation(SpcCeremonyFixture::RP_ID)->withSpc()->withScope('spc-enrollment-' . $policy)
                ->withOptionsStorage($this->storage($store))->withCredentialRepository($this->credentials)
                ->withAllowedOrigins([SpcCeremonyFixture::ORIGIN])->withSaveCredential($policy === 'automatic')
                ->verify($request);
            if ($outcome->spc?->registrationPaymentVerified !== true) {
                return new JsonResponse([
                    'status' => 'incomplete',
                ], 422);
            }
            if ($policy === 'manual') {
                if ($this->credentials->findOneByCredentialId($outcome->credentialRecord->publicKeyCredentialId) !== null) {
                    return new JsonResponse([
                        'status' => 'rejected',
                    ], 400);
                }
                $this->credentials->saveCredentialRecord($outcome->credentialRecord);
            }
        } catch (Throwable) {
            return new JsonResponse([
                'status' => 'rejected',
            ], 400);
        }

        return new JsonResponse([
            'status' => 'enrolled',
        ], 201);
    }

    private function storage(string $store): OptionsStorage
    {
        return $store === 'cache' ? $this->cache : $this->session;
    }
}
