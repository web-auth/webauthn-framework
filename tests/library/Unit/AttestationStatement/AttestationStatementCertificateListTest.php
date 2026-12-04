<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\AttestationStatement;

use Cose\Algorithm\Manager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\AttestationStatement\AndroidKeyAttestationStatementSupport;
use Webauthn\AttestationStatement\AppleAttestationStatementSupport;
use Webauthn\AttestationStatement\AttestationStatementSupport;
use Webauthn\AttestationStatement\FidoU2FAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;
use Webauthn\Exception\AttestationStatementException;

/**
 * The "x5c" of an attestation statement is a CBOR array. The CBOR decoder turns a map into an array that keeps the
 * keys and the order the client gave its entries: the certificate under the key 0, which the supports read as the
 * attestation certificate, could then differ from the first entry, which the certificate chain validator takes as the
 * end-entity certificate. Such a statement is refused when it is loaded.
 *
 * @internal
 */
final class AttestationStatementCertificateListTest extends TestCase
{
    /**
     * @param array<string, mixed> $attStmt
     */
    #[Test]
    #[DataProvider('statementsWhoseCertificatesAreNotAList')]
    public function aStatementWhoseCertificatesAreNotAListIsNotLoaded(
        AttestationStatementSupport $support,
        array $attStmt
    ): void {
        $this->expectException(AttestationStatementException::class);
        $this->expectExceptionMessageMatches('/^The attestation statement value "x5c" must be a list with /');

        $support->load([
            'fmt' => $support->name(),
            'attStmt' => $attStmt,
        ]);
    }

    /**
     * @return iterable<string, array{AttestationStatementSupport, array<string, mixed>}>
     */
    public static function statementsWhoseCertificatesAreNotAList(): iterable
    {
        $first = (string) file_get_contents(__DIR__ . '/../../certificates/chain/1.der');
        $second = (string) file_get_contents(__DIR__ . '/../../certificates/chain/2.der');
        $maps = [
            'the key 0 is not the first entry' => [
                1 => $second,
                0 => $first,
            ],
            'there is no key 0' => [
                1 => $first,
            ],
            'a key is missing' => [
                0 => $first,
                2 => $second,
            ],
            'a key is a text string' => [
                0 => $first,
                'x' => $second,
            ],
        ];
        foreach ($maps as $name => $x5c) {
            yield 'packed, ' . $name => [
                PackedAttestationStatementSupport::create(Manager::create()),
                [
                    'sig' => 'signature',
                    'alg' => -7,
                    'x5c' => $x5c,
                ],
            ];
            yield 'android-key, ' . $name => [
                AndroidKeyAttestationStatementSupport::create(),
                [
                    'sig' => 'signature',
                    'alg' => -7,
                    'x5c' => $x5c,
                ],
            ];
            yield 'apple, ' . $name => [
                AppleAttestationStatementSupport::create(),
                [
                    'x5c' => $x5c,
                ],
            ];
            yield 'fido-u2f, ' . $name => [
                FidoU2FAttestationStatementSupport::create(),
                [
                    'sig' => 'signature',
                    'x5c' => $x5c,
                ],
            ];
        }
    }
}
