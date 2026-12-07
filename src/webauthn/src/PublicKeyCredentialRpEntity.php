<?php

declare(strict_types=1);

namespace Webauthn;

use function trigger_deprecation;

class PublicKeyCredentialRpEntity extends PublicKeyCredentialEntity
{
    /**
     * @deprecated since 5.3.0 and will be removed in 6.0.0. The serialized options default rp.name to the Relying Party ID. Please set "" instead.
     */
    public string $name = '';

    public function __construct(
        string $name = '',
        public readonly ?string $id = null,
    ) {
        if ($name !== '') {
            trigger_deprecation(
                'web-auth/webauthn-lib',
                '5.3.0',
                'Setting the "name" field on "PublicKeyCredentialRpEntity" is deprecated since 5.3.0 and will be removed in 6.0.0. The serialized options default rp.name to the Relying Party ID. Please set "" instead.'
            );
        }
        $this->name = $name;
    }

    public static function create(string $name = '', ?string $id = null): self
    {
        return new self($name, $id);
    }
}
