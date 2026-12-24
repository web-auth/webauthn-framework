<?php

declare(strict_types=1);

use ParagonIE\ConstantTime\Base64UrlSafe;
use Webauthn\Tests\SpcCeremonyFixture;

require dirname(__DIR__) . '/vendor/autoload.php';

$case = $argv[1] ?? '';
if (! in_array($case, ['packed-registration', 'payment-assertion'], true)) {
    fwrite(\STDERR, "Choose packed-registration or payment-assertion. The fixture is printed to stdout.\n");
    exit(1);
}

$fixture = new SpcCeremonyFixture();
$serializer = SpcCeremonyFixture::serializer();
$registration = $case === 'packed-registration';
$context = $registration
    ? SpcCeremonyFixture::context()
    : SpcCeremonyFixture::context(top: SpcCeremonyFixture::MERCHANT, cross: true);
$marker = [
    'other_keys_can_be_added_here' => 'An unfamiliar signed field',
];
$credential = $registration
    ? $fixture->registration($context, withProof: true, clientChanges: $marker, bom: true)
    : $fixture->payment($context, withProof: true, clientChanges: $marker, bom: true);
$options = $registration ? $fixture->registrationOptions() : $fixture->paymentOptions($context);
$payload = [
    'version' => 1,
    'generator' => 'tests/generate-spc-replay.php ' . $case,
    'credential' => $credential,
    'options' => json_decode($serializer->serialize($options, 'json'), true, flags: \JSON_THROW_ON_ERROR),
    'expectedClientDataJSON' => $credential['response']['clientDataJSON'],
    'context' => [
        'origin' => $context->origin,
        'topOrigin' => $context->topOrigin,
        'crossOrigin' => $context->crossOrigin,
        'expiresAt' => $context->expiresAt,
    ],
    'verificationTime' => SpcCeremonyFixture::CLOCK,
    'credentialPublicKey' => Base64UrlSafe::encodeUnpadded($fixture->record()->credentialPublicKey),
];
if (! $registration) {
    $payload['record'] = json_decode($serializer->serialize($fixture->record(), 'json'), true, flags: \JSON_THROW_ON_ERROR);
    // Keep the browser expectations independent of the options serializer.
    $payload['expectedPaymentRequest'] = [
        'methodData' => [[
            'supportedMethods' => 'secure-payment-confirmation',
            'data' => [
                'rpId' => SpcCeremonyFixture::RP_ID,
                'challenge' => bin2hex($fixture->challenge),
                'credentialIds' => [bin2hex($fixture->credentialId)],
                'payeeName' => 'Example Café',
                'instrument' => [
                    'displayName' => 'Example card',
                    'icon' => SpcCeremonyFixture::ICON,
                    'iconMustBeShown' => true,
                ],
            ],
        ]],
        'details' => [
            'total' => [
                'label' => 'Total',
                'amount' => [
                    'currency' => 'USD',
                    'value' => '12.30',
                ],
            ],
        ],
    ];
}

echo json_encode($payload, \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES) . "\n";
