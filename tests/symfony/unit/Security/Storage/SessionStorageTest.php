<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Unit\Security\Storage;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use function sprintf;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\Tests\SpcCeremonyFixture;

/**
 * @internal
 */
final class SessionStorageTest extends TestCase
{
    private const CHALLENGE = 'challenge';

    #[Test]
    public function theScopeOfTheItemIsKeptInTheSession(): void
    {
        $storage = new SessionStorage($this->requestStack(new Session(new MockArraySessionStorage())));

        $storage->store(Item::create($this->options(), null)->withScope('firewall.main'));

        static::assertSame('firewall.main', $storage->get(self::CHALLENGE)->getScope());
    }

    #[Test]
    public function anItemStoredWithoutScopeComesBackWithoutScope(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $storage = new SessionStorage($this->requestStack($session));

        $storage->store(Item::create($this->options(), null));

        static::assertArrayNotHasKey('spcContext', $session->get($this->sessionKey()));
        static::assertArrayNotHasKey('spcVersion', $session->get($this->sessionKey()));
        static::assertArrayNotHasKey('requireBrowserBoundKey', $session->get($this->sessionKey()));
        $item = $storage->get(self::CHALLENGE);
        static::assertNull($item->getScope());
        static::assertNull($item->getSpcContext());
        static::assertFalse($item->requiresBrowserBoundKey());
    }

    /**
     * Sessions opened before the scope existed hold the options and the user entity only.
     */
    #[Test]
    public function aSessionValueWrittenBeforeTheScopeExistedStillLoads(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set($this->sessionKey(), [
            'options' => $this->options(),
            'userEntity' => null,
        ]);
        $storage = new SessionStorage($this->requestStack($session));

        $item = $storage->get(self::CHALLENGE);

        static::assertNull($item->getScope());
        static::assertNull($item->getSpcContext());
        static::assertSame(self::CHALLENGE, $item->getPublicKeyCredentialOptions()->challenge);
    }

    #[Test]
    public function aSessionValueWithAnInvalidScopeIsRejected(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set($this->sessionKey(), [
            'options' => $this->options(),
            'userEntity' => null,
            'scope' => ['firewall.main'],
        ]);
        $storage = new SessionStorage($this->requestStack($session));

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('No valid options scope available for this session.');

        $storage->get(self::CHALLENGE);
    }

    #[Test]
    #[DataProvider('issuedProofPolicies')]
    public function aMarkedSessionItemRetainsContextMediationAndBinaryValues(bool $required): void
    {
        $fixture = new SpcCeremonyFixture("credential\0\xff", "user\0\xff");
        $options = $fixture->registrationOptions('conditional');
        $context = SpcCeremonyFixture::context();
        $session = new Session(new MockArraySessionStorage());
        $storage = new SessionStorage($this->requestStack($session));
        $storage->store(Item::create($options, $options->user, 'https://issuer.example.test')
            ->withScope('spc-enrollment')->withSpc($context)->withRequiredBrowserBoundKey($required));

        $rawItem = $session->get($this->sessionKey($options->challenge));
        static::assertSame(1, $rawItem['spcVersion']);
        static::assertSame($required, $rawItem['requireBrowserBoundKey']);
        $item = $storage->get($options->challenge);
        static::assertEquals($context, $item->getSpcContext());
        static::assertSame('spc-enrollment', $item->getScope());
        static::assertSame('https://issuer.example.test', $item->getCeremonyOrigin());
        static::assertSame($fixture->handle, $item->getPublicKeyCredentialUserEntity()?->id);
        static::assertEquals($options, $item->getPublicKeyCredentialOptions());
        static::assertSame($required, $item->requiresBrowserBoundKey());
        $this->expectException(BadRequestHttpException::class);
        $storage->get($options->challenge);
    }

    public static function issuedProofPolicies(): iterable
    {
        yield 'optional' => [false];
        yield 'required' => [true];
    }

    #[Test]
    public function readsLegacySpcSessionsAsOptionalAndOnlyDeprecatesTheLegacyFormat(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $context = SpcCeremonyFixture::context();
        $options = $this->options();
        $session->set($this->sessionKey(), [
            'options' => $options,
            'userEntity' => null,
            'ceremonyOrigin' => 'https://issuer.example.test',
            'scope' => 'spc-payment',
            'spcContext' => (array) $context,
        ]);
        $storage = new SessionStorage($this->requestStack($session));
        $deprecations = [];
        set_error_handler(static function (int $level, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $legacy = $storage->get(self::CHALLENGE);
            static::assertFalse($session->has($this->sessionKey()));
            $storage->store($legacy);
            $versioned = $storage->get(self::CHALLENGE);
        } finally {
            restore_error_handler();
        }

        static::assertEquals($context, $legacy->getSpcContext());
        static::assertSame('spc-payment', $legacy->getScope());
        static::assertSame('https://issuer.example.test', $legacy->getCeremonyOrigin());
        static::assertSame($options, $legacy->getPublicKeyCredentialOptions());
        static::assertFalse($legacy->requiresBrowserBoundKey());
        static::assertEquals($legacy, $versioned);
        static::assertSame(
            ['Since web-auth/webauthn-symfony-bundle 5.4.2: Support for unversioned SPC session options is deprecated and will be removed in 6.0.0. Use newly issued SPC options after upgrading to 6.0.0.'],
            $deprecations,
        );
    }

    #[Test]
    #[DataProvider('invalidSpcContexts')]
    public function rejectsMalformedStoredSpcContext(mixed $context): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set($this->sessionKey(), [
            'options' => $this->options(),
            'userEntity' => null,
            'scope' => 'spc-payment',
            'spcContext' => $context,
        ]);
        $storage = new SessionStorage($this->requestStack($session));

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('No valid SPC context available for this session.');
        try {
            $storage->get(self::CHALLENGE);
        } finally {
            static::assertFalse($session->has($this->sessionKey()));
        }
    }

    public static function invalidSpcContexts(): iterable
    {
        $context = (array) SpcCeremonyFixture::context();
        yield 'explicit null marker' => [null];
        yield 'non-dictionary' => [true];
        yield 'missing fields' => [[
            'origin' => $context['origin'],
        ]];
        yield 'untyped framing' => [
            array_replace($context, [
                'crossOrigin' => 1,
            ])];
        yield 'untyped deadline' => [
            array_replace($context, [
                'expiresAt' => '123',
            ])];
        yield 'inconsistent same-origin context' => [
            array_replace($context, [
                'topOrigin' => SpcCeremonyFixture::MERCHANT,
            ])];
    }

    #[Test]
    #[DataProvider('invalidSpcPolicies')]
    public function rejectsMissingMistypedOrUnmarkedProofPolicy(array $fields, string $reason): void
    {
        $session = new Session(new MockArraySessionStorage());
        $session->set($this->sessionKey(), [
            'options' => $this->options(),
            'userEntity' => null,
        ] + $fields);
        $storage = new SessionStorage($this->requestStack($session));

        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage($reason);
        $storage->get(self::CHALLENGE);
    }

    public static function invalidSpcPolicies(): iterable
    {
        $legacy = [
            'spcContext' => (array) SpcCeremonyFixture::context(),
        ];
        $marked = $legacy + [
            'spcVersion' => 1,
        ];
        yield 'versioned session with missing policy' => [$marked, 'No valid SPC proof policy'];
        yield 'explicit null' => [$marked + [
            'requireBrowserBoundKey' => null,
        ], 'No valid SPC proof policy'];
        yield 'text boolean' => [$marked + [
            'requireBrowserBoundKey' => 'true',
        ], 'No valid SPC proof policy'];
        yield 'integer boolean' => [$marked + [
            'requireBrowserBoundKey' => 0,
        ], 'No valid SPC proof policy'];
        yield 'policy without version' => [$legacy + [
            'requireBrowserBoundKey' => true,
        ], 'No supported SPC options format'];
        yield 'null version' => [$legacy + [
            'spcVersion' => null,
        ], 'No supported SPC options format'];
        yield 'string version' => [$legacy + [
            'spcVersion' => '1',
            'requireBrowserBoundKey' => false,
        ], 'No supported SPC options format'];
        yield 'unknown version' => [$legacy + [
            'spcVersion' => 2,
            'requireBrowserBoundKey' => true,
        ], 'No supported SPC options format'];
        yield 'policy without context' => [[
            'requireBrowserBoundKey' => false,
        ], 'requires an SPC context'];
        yield 'version without context' => [[
            'spcVersion' => 1,
        ], 'requires an SPC context'];
    }

    /**
     * A request stack that hands out `$session`. It does not rely on the constructor arguments of {@see RequestStack},
     * which the oldest supported Symfony versions do not have.
     */
    private function requestStack(SessionInterface $session): RequestStack
    {
        return new class($session) extends RequestStack {
            public function __construct(
                private readonly SessionInterface $session
            ) {
            }

            public function getSession(): SessionInterface
            {
                return $this->session;
            }
        };
    }

    private function options(): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(self::CHALLENGE, 'example.com');
    }

    private function sessionKey(string $challenge = self::CHALLENGE): string
    {
        return sprintf('WEBAUTHN_PUBLIC_KEY_OPTIONS-%s', hash('xxh128', $challenge));
    }
}
