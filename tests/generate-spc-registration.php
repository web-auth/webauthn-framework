<?php

declare(strict_types=1);

use Webauthn\Tests\SpcRegistrationFixture;

require dirname(__DIR__) . '/vendor/autoload.php';

try {
    SpcRegistrationFixture::regenerate();
    fwrite(\STDOUT, "Wrote tests/fixtures/spc/registration-with-bbk.json\n");
} catch (Throwable $exception) {
    fwrite(\STDERR, $exception->getMessage() . "\n");
    exit(1);
}
