<?php

declare(strict_types=1);

namespace Webauthn;

/**
 * Base class of the Relying Party and user entities. Since 6.0.0, the "name" member is declared by each entity:
 * PublicKeyCredentialUserEntity::$name is a first-class field, PublicKeyCredentialRpEntity::$name is deprecated.
 */
abstract class PublicKeyCredentialEntity
{
}
