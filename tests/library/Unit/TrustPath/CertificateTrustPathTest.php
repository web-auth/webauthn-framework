<?php

declare(strict_types=1);

namespace Webauthn\Tests\Unit\TrustPath;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Webauthn\TrustPath\CertificateTrustPath;

/**
 * The attestation statement supports read the attestation certificate under the key 0 of the trust path, and the
 * certificate chain validator starts from its first entry. The trust path keeps its certificates as a list so that
 * both are the same certificate, whatever the keys of the array it is built from.
 *
 * @internal
 */
final class CertificateTrustPathTest extends TestCase
{
    /**
     * @param array<array-key, string> $certificates
     * @param list<string> $expected
     */
    #[Test]
    #[DataProvider('certificates')]
    public function theCertificatesAreKeptAsAListInTheOrderTheyAreGiven(array $certificates, array $expected): void
    {
        static::assertSame($expected, CertificateTrustPath::create($certificates)->certificates);
        static::assertSame($expected, (new CertificateTrustPath($certificates))->certificates);
    }

    /**
     * @return iterable<string, array{array<array-key, string>, list<string>}>
     */
    public static function certificates(): iterable
    {
        yield 'a list' => [['first', 'second'], ['first', 'second']];
        yield 'the key 0 is not the first entry' => [[
            1 => 'first',
            0 => 'second',
        ], ['first', 'second']];
        yield 'there is no key 0' => [[
            1 => 'first',
        ], ['first']];
        yield 'a key is a text string' => [[
            'x' => 'first',
            0 => 'second',
        ], ['first', 'second']];
    }
}
