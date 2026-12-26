<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Security\Storage;

/**
 * An options store that preserves the complete SPC item, including its scope, context and proof requirement.
 *
 * A custom adapter should isolate SPC challenges from ordinary WebAuthn and the relying party must
 * enforce a single-use claim for its pending operation.
 */
interface SpcOptionsStorage extends OptionsStorage
{
}
