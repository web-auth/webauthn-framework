<?php

declare(strict_types=1);

namespace Webauthn;

use function strlen;
use Webauthn\Exception\InvalidDataException;

class PublicKeyCredentialUserEntity extends PublicKeyCredentialEntity
{
    public readonly string $id;

    public function __construct(
        /**
         * Human-palatable identifier of the user account, such as a username or an email address. Declared here since
         * 6.0.0; it was inherited from PublicKeyCredentialEntity before.
         */
        public string $name,
        string $id,
        public readonly string $displayName,
    ) {
        strlen($id) <= 64 || throw InvalidDataException::create($id, 'User ID max length is 64 bytes');
        $this->id = $id;
    }

    public static function create(string $name, string $id, string $displayName): self
    {
        return new self($name, $id, $displayName);
    }
}
