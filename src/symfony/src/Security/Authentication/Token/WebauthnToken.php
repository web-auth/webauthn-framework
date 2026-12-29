<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Authentication\Token;

use function assert;
use function is_array;
use Symfony\Component\Security\Core\Authentication\Token\AbstractToken;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\Bundle\Security\Authorization\Voter\IsUserPresentVoter;
use Webauthn\Bundle\Security\Authorization\Voter\IsUserVerifiedVoter;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialUserEntity;

class WebauthnToken extends AbstractToken
{
    /**
     * Since 6.0.0, the constructor no longer takes the "$reservedForFutureUse1" and "$reservedForFutureUse2"
     * arguments, and the serialized payload no longer carries them: a token serialized by 5.x cannot be unserialized.
     */
    public function __construct(
        private readonly PublicKeyCredentialUserEntity $publicKeyCredentialUserEntity,
        private readonly PublicKeyCredentialOptions $publicKeyCredentialOptions,
        private readonly PublicKeyCredentialDescriptor $publicKeyCredentialDescriptor,
        private readonly bool $isUserPresent,
        private readonly bool $isUserVerified,
        private readonly int $signCount,
        private readonly null|AuthenticationExtensions $extensions,
        private readonly string $firewallName,
        array $roles = [],
        private readonly bool $isBackupEligible = false,
        private readonly bool $isBackedUp = false,
    ) {
        parent::__construct($roles);
    }

    /**
     * @return array<mixed>
     */
    public function __serialize(): array
    {
        return [
            $this->publicKeyCredentialUserEntity,
            $this->publicKeyCredentialDescriptor,
            $this->publicKeyCredentialOptions,
            $this->isUserPresent,
            $this->isUserVerified,
            $this->isBackupEligible,
            $this->isBackedUp,
            $this->signCount,
            $this->extensions,
            $this->firewallName,
            parent::__serialize(),
        ];
    }

    /**
     * @param array{
     *     0: PublicKeyCredentialUserEntity,
     *     1: PublicKeyCredentialDescriptor,
     *     2: PublicKeyCredentialOptions,
     *     3: bool,
     *     4: bool,
     *     5: bool,
     *     6: bool,
     *     7: int,
     *     8: AuthenticationExtensions|null,
     *     9: string,
     *     10: array<mixed>,
     * } $data
     */
    public function __unserialize(array $data): void
    {
        [
            $this->publicKeyCredentialUserEntity,
            $this->publicKeyCredentialDescriptor,
            $this->publicKeyCredentialOptions,
            $this->isUserPresent,
            $this->isUserVerified,
            $this->isBackupEligible,
            $this->isBackedUp,
            $this->signCount,
            $this->extensions,
            $this->firewallName,
            $parentData
        ] = $data;
        assert(is_array($parentData), 'Invalid data');

        parent::__unserialize($parentData);
    }

    public function getCredentials(): PublicKeyCredentialDescriptor
    {
        return $this->getPublicKeyCredentialDescriptor();
    }

    public function getPublicKeyCredentialUserEntity(): PublicKeyCredentialUserEntity
    {
        return $this->publicKeyCredentialUserEntity;
    }

    public function getPublicKeyCredentialDescriptor(): PublicKeyCredentialDescriptor
    {
        return $this->publicKeyCredentialDescriptor;
    }

    public function getPublicKeyCredentialOptions(): PublicKeyCredentialOptions
    {
        return $this->publicKeyCredentialOptions;
    }

    public function isUserPresent(): bool
    {
        return $this->isUserPresent;
    }

    public function isUserVerified(): bool
    {
        return $this->isUserVerified;
    }

    public function getSignCount(): int
    {
        return $this->signCount;
    }

    public function isBackupEligible(): bool
    {
        return $this->isBackupEligible;
    }

    public function isBackedUp(): bool
    {
        return $this->isBackedUp;
    }

    public function getExtensions(): ?AuthenticationExtensions
    {
        return $this->extensions;
    }

    public function getFirewallName(): string
    {
        return $this->firewallName;
    }

    /**
     * @return string[]
     */
    public function getAttributes(): array
    {
        /** @var string[] $attributes */
        $attributes = parent::getAttributes();
        if ($this->isUserVerified) {
            $attributes[] = IsUserVerifiedVoter::IS_USER_VERIFIED;
        }
        if ($this->isUserPresent) {
            $attributes[] = IsUserPresentVoter::IS_USER_PRESENT;
        }

        return $attributes;
    }
}
