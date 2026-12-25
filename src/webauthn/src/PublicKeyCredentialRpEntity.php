<?php

declare(strict_types=1);

namespace Webauthn;

use function func_get_args;
use function func_num_args;
use Webauthn\Exception\InvalidDataException;

/**
 * The Relying Party of a ceremony, identified by its RP ID.
 *
 * Since 6.0.0 the entity carries the RP ID only. Its "name" member, deprecated by WebAuthn Level 3 (section 5.4.1)
 * and by 5.3.0, is serialized as the RP ID. The constructor and create() take the RP ID as their only argument: a
 * second argument is refused, since it is the RP ID of a call written for 5.x, as in create("", "example.com"),
 * whose first argument would otherwise be taken as the RP ID. An empty RP ID is refused too. A null RP ID leaves the
 * client to use the effective domain of the page (section 5.1.3).
 */
class PublicKeyCredentialRpEntity extends PublicKeyCredentialEntity
{
    private const MIGRATION_MESSAGE = 'Since 6.0.0, PublicKeyCredentialRpEntity takes the RP ID as its only argument: remove the former "name" argument, as in create("example.com") instead of create("", "example.com").';

    public function __construct(
        public readonly ?string $id = null,
    ) {
        func_num_args() <= 1 || throw InvalidDataException::create(func_get_args(), self::MIGRATION_MESSAGE);
        $id !== '' || throw InvalidDataException::create(
            $id,
            'The RP ID cannot be an empty string. Leave it null for the client to use the effective domain of the page.'
        );
    }

    public static function create(?string $id = null): self
    {
        func_num_args() <= 1 || throw InvalidDataException::create(func_get_args(), self::MIGRATION_MESSAGE);

        return new self($id);
    }
}
