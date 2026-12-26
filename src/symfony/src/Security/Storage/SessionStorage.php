<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Storage;

use function array_key_exists;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function sprintf;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use function trigger_deprecation;
use Webauthn\Exception\InvalidDataException;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;

final readonly class SessionStorage implements SpcOptionsStorage
{
    private const SESSION_PARAMETER = 'WEBAUTHN_PUBLIC_KEY_OPTIONS';

    private const SPC_SESSION_VERSION = 1;

    public function __construct(
        private RequestStack $requestStack
    ) {
    }

    public function store(Item $item, string|null $tag = null): void
    {
        $session = $this->requestStack->getSession();
        $key = sprintf(
            '%s-%s',
            self::SESSION_PARAMETER,
            hash('xxh128', $item->getPublicKeyCredentialOptions()->challenge)
        );
        $sessionValue = [
            'options' => $item->getPublicKeyCredentialOptions(),
            'userEntity' => $item->getPublicKeyCredentialUserEntity(),
            'ceremonyOrigin' => $item->getCeremonyOrigin(),
            'scope' => $item->getScope(),
        ];
        $context = $item->getSpcContext();
        if ($context !== null) {
            $sessionValue['spcContext'] = [
                'origin' => $context->origin,
                'topOrigin' => $context->topOrigin,
                'crossOrigin' => $context->crossOrigin,
                'expiresAt' => $context->expiresAt,
            ];
            $sessionValue['spcVersion'] = self::SPC_SESSION_VERSION;
            $sessionValue['requireBrowserBoundKey'] = $item->requiresBrowserBoundKey();
        }
        $session->set($key, $sessionValue);
    }

    public function get(string $challenge): Item
    {
        $session = $this->requestStack->getSession();
        $key = sprintf('%s-%s', self::SESSION_PARAMETER, hash('xxh128', $challenge));
        $sessionValue = $session->remove($key);
        if (! is_array($sessionValue) || ! array_key_exists('options', $sessionValue) || ! array_key_exists(
            'userEntity',
            $sessionValue
        )) {
            throw new BadRequestHttpException('No public key credential options available for this session.');
        }

        $publicKeyCredentialRequestOptions = $sessionValue['options'];
        $userEntity = $sessionValue['userEntity'];
        $ceremonyOrigin = $sessionValue['ceremonyOrigin'] ?? null;
        $scope = $sessionValue['scope'] ?? null;

        if (! $publicKeyCredentialRequestOptions instanceof PublicKeyCredentialOptions) {
            throw new BadRequestHttpException('No public key credential options available for this session.');
        }
        if ($userEntity !== null && ! $userEntity instanceof PublicKeyCredentialUserEntity) {
            throw new BadRequestHttpException('No user entity available for this session.');
        }
        if ($scope !== null && ! is_string($scope)) {
            throw new BadRequestHttpException('No valid options scope available for this session.');
        }

        is_string($ceremonyOrigin) || $ceremonyOrigin === null || throw new BadRequestHttpException(
            'No valid ceremony origin available for this session.'
        );

        $item = Item::create($publicKeyCredentialRequestOptions, $userEntity, $ceremonyOrigin)->withScope($scope);
        $hasVersion = array_key_exists('spcVersion', $sessionValue);
        $hasProofPolicy = array_key_exists('requireBrowserBoundKey', $sessionValue);
        if (! array_key_exists('spcContext', $sessionValue)) {
            (! $hasVersion && ! $hasProofPolicy)
                || throw new BadRequestHttpException('An SPC session version or proof policy requires an SPC context.');

            return $item;
        }

        $item = $item->withSpc(self::restoreSpcContext($sessionValue['spcContext']));
        if (! $hasVersion && ! $hasProofPolicy) {
            trigger_deprecation(
                'web-auth/webauthn-symfony-bundle',
                '5.4.2',
                'Support for unversioned SPC session options is deprecated and will be removed in 6.0.0. Use newly issued SPC options after upgrading to 6.0.0.',
            );

            return $item;
        }

        ($sessionValue['spcVersion'] ?? null) === self::SPC_SESSION_VERSION
            || throw new BadRequestHttpException('No supported SPC options format available for this session.');
        $required = $sessionValue['requireBrowserBoundKey'] ?? null;
        is_bool($required) || throw new BadRequestHttpException('No valid SPC proof policy available for this session.');

        return $item->withRequiredBrowserBoundKey($required);
    }

    private static function restoreSpcContext(mixed $context): SpcContext
    {
        (is_array($context)
            && is_string($context['origin'] ?? null)
            && is_string($context['topOrigin'] ?? null)
            && is_bool($context['crossOrigin'] ?? null)
            && is_int($context['expiresAt'] ?? null))
            || throw new BadRequestHttpException('No valid SPC context available for this session.');

        try {
            return new SpcContext($context['origin'], $context['topOrigin'], $context['crossOrigin'], $context['expiresAt']);
        } catch (InvalidDataException $exception) {
            throw new BadRequestHttpException('No valid SPC context available for this session.', $exception);
        }
    }
}
