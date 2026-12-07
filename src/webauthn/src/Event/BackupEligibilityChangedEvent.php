<?php

declare(strict_types=1);

namespace Webauthn\Event;

use Webauthn\CredentialRecord;

/**
 * Event dispatched when the backup eligibility flag (BE) of a credential record is recorded.
 *
 * The BE flag indicates whether the credential is a multi-device credential. It is set when the credential is created
 * and never changes afterwards, so the event is only dispatched when the credential record had no value yet: by the
 * registration ceremony, and by the first authentication ceremony of a record stored before the flag was tracked.
 * An assertion that claims another value than the recorded one is rejected.
 */
final readonly class BackupEligibilityChangedEvent implements WebauthnEvent
{
    public function __construct(
        public CredentialRecord $credentialRecord,
        public ?bool $previousValue,
        public ?bool $newValue
    ) {
    }
}
