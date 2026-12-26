<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use function is_array;
use LogicException;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use function sprintf;
use function strtolower;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AuthenticatorResponse;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SpcOptionsStorage;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\CredentialRecord;
use Webauthn\Event\CanDispatchEvents;
use Webauthn\Event\NullEventDispatcher;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\MetadataService\CanLogData;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcCredential;
use Webauthn\SecurePaymentConfirmation\SpcOptionsValidator;
use Webauthn\SecurePaymentConfirmation\SpcResult;
use Webauthn\SecurePaymentConfirmation\SpcVerifier;

/**
 * Common skeleton shared by {@see WebauthnAttestationVerifier} and
 * {@see WebauthnAssertionVerifier}. Reads the JSON body, deserialises it as a
 * {@see PublicKeyCredential}, retrieves the matching ceremony options from
 * {@see OptionsStorage}, and delegates the ceremony-specific validation to
 * subclasses.
 *
 * Pre-validation problems (missing JSON body, malformed payload, wrong response
 * type, unknown challenge) bubble up as {@see BadRequestHttpException} so the
 * Symfony HTTP layer turns them into HTTP 400. Validation failures raised by
 * the underlying validator are wrapped in
 * {@see WebauthnAuthenticationFailureException} so the controller can build a
 * contextual response (e.g. a Signal API payload to drop a stale credential
 * from the platform UI).
 *
 * The stored options are only redeemed when they were issued under the scope of
 * this verifier, {@see AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE} unless
 * {@see self::withScope()} narrows it. Options issued by the endpoints of the
 * firewall or of the `controllers` section are refused, and so are the options
 * of a helper bound to another scope. Options stored without scope by
 * application code are accepted.
 *
 * Implements {@see CanLogData} and {@see CanDispatchEvents} so the bundle's
 * autoconfiguration tags propagate the configured logger and event dispatcher
 * here. Both are forwarded to any one-off validator the verifier may
 * instantiate when {@see self::withAllowedOrigins()} is set.
 */
abstract class AbstractWebauthnVerifier implements CanLogData, CanDispatchEvents
{
    /**
     * @var list<string>|null
     */
    protected ?array $allowedOriginsOverride = null;

    protected bool $allowSubdomainsOverride = false;

    private bool $allowSubdomainsIsOverridden = false;

    protected bool $ceremonyOriginPinning = false;

    protected ?TopOriginValidator $topOriginValidatorOverride = null;

    protected bool $topOriginValidatorIsOverridden = false;

    protected string $scope = AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE;

    protected LoggerInterface $logger;

    protected EventDispatcherInterface $eventDispatcher;

    private bool $eventDispatcherIsConfigured = false;

    private readonly ClockInterface $clock;

    private bool $spc = false;

    protected ?SpcCredential $spcCredential = null;

    protected ?SpcContext $spcContext = null;

    private ?bool $requireBrowserBoundKey = null;

    protected ?SpcResult $spcResult = null;

    public function __construct(
        protected readonly SerializerInterface $serializer,
        protected OptionsStorage $storage,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new NativeClock();
        $this->logger = new NullLogger();
        $this->eventDispatcher = new NullEventDispatcher();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function setEventDispatcher(EventDispatcherInterface $eventDispatcher): void
    {
        $this->eventDispatcher = $eventDispatcher;
        $this->eventDispatcherIsConfigured = true;
    }

    /**
     * Override the set of accepted origins for this single verification.
     * Equivalent to the global `webauthn.allowed_origins` configuration but
     * scoped to the current verifier instance: the underlying
     * {@see \Webauthn\CeremonyStep\CeremonyStepManagerFactory} is asked to
     * produce a fresh {@see \Webauthn\CeremonyStep\CeremonyStepManager} that
     * uses these origins, without mutating the factory's global state.
     *
     * @param list<string> $origins
     */
    public function withAllowedOrigins(array $origins): static
    {
        $clone = clone $this;
        $clone->allowedOriginsOverride = array_values($origins);

        return $clone;
    }

    public function withAllowSubdomains(bool $allow = true): static
    {
        $clone = clone $this;
        $clone->allowSubdomainsOverride = $allow;
        $clone->allowSubdomainsIsOverridden = true;

        return $clone;
    }

    /**
     * For ordinary WebAuthn, require the response origin to match the origin of
     * the HTTP options request in addition to the configured allow list.
     *
     * Origins that share a Relying Party ID rarely share a trust level: an
     * assertion phished on a low-trust origin (an XSS on a marketing site, a
     * customer-controlled subdomain) is otherwise replayable against a
     * high-trust origin of the same allow list. Pinning closes that replay
     * window by comparing `clientDataJSON.origin` with the origin recorded when
     * the options were generated.
     *
     * Fails closed: a ceremony stored without an origin (options generated by a
     * previous version of the bundle and still in the cache, or by a custom
     * code path that builds the `Item` itself) is rejected. Native app facets
     * (`android:apk-key-hash:...`) and flows whose options request and
     * ceremony do not share an origin must keep pinning disabled.
     *
     * SPC verification checks the expected caller origin, framing and top origin
     * from the issued {@see SpcContext}. The options endpoint may use a different
     * HTTP origin.
     *
     * @see https://github.com/w3c/webauthn/issues/2466
     */
    public function withCeremonyOriginPinning(bool $enable = true): static
    {
        $clone = clone $this;
        $clone->ceremonyOriginPinning = $enable;

        return $clone;
    }

    /**
     * Override the top-origin validator used by `CheckTopOrigin` for this single
     * verification. Pass `null` to explicitly disable cross-origin top-origin
     * validation per call (e.g. when the global `top_origin_validator` config
     * is set but a specific endpoint should not enforce it). Triggers the
     * factory-clone path so the global state stays untouched.
     */
    public function withTopOriginValidator(?TopOriginValidator $topOriginValidator): static
    {
        $clone = clone $this;
        $clone->topOriginValidatorOverride = $topOriginValidator;
        $clone->topOriginValidatorIsOverridden = true;

        return $clone;
    }

    /**
     * Override the bundle's `OptionsStorage` for this single verification.
     * Useful for multi-tenant setups where some routes read/write challenges
     * to a different cache than the global default.
     */
    public function withOptionsStorage(OptionsStorage $storage): static
    {
        $clone = clone $this;
        $clone->storage = $storage;

        return $clone;
    }

    /**
     * Only redeems the options issued under this scope, see
     * {@see AbstractWebauthnOptionsBuilder::withScope()}.
     */
    public function withScope(string $scope): static
    {
        $scope !== '' || throw new LogicException('The scope must not be empty.');
        $clone = clone $this;
        $clone->scope = $scope;

        return $clone;
    }

    /**
     * Verify an SPC response against marked options issued under the same dedicated scope.
     * Use a {@see SpcOptionsStorage} that atomically claims an authorized pending operation before redemption.
     * Validation events carry credential data and run before enrollment or settlement. Use the returned outcome and
     * the application's committed state for those decisions. Restrict access to event listeners and the debug profiler.
     * A registration with registrationPaymentVerified equal to false returns for inspection and skips automatic saving.
     * At an HTTP boundary, handle failures before kernel exception logging. Keep the exception chain internal.
     */
    public function withSpc(): static
    {
        $clone = clone $this;
        $clone->spc = true;

        return $clone;
    }

    /**
     * Require proof for SPC verification. Passing false still honors a requirement stored at issuance.
     */
    public function withRequiredBrowserBoundKey(bool $required = true): static
    {
        $clone = clone $this;
        $clone->requireBrowserBoundKey = $required;

        return $clone;
    }

    public function verify(Request $request): WebauthnVerificationResult
    {
        ($this->spc || $this->requireBrowserBoundKey === null)
            || throw new LogicException('A browser-bound key policy requires SPC verification.');
        if ($this->spc) {
            $this->scope !== AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE
                || throw new LogicException('SPC requires a dedicated options scope.');
            $this->storage instanceof SpcOptionsStorage
                || throw new LogicException('SPC requires an SPC-compatible options store.');
        }

        $credential = $this->loadCredential($request);
        $publicKeyCredential = $credential instanceof SpcCredential ? $credential->credential : $credential;
        $authenticatorResponse = $publicKeyCredential->response;
        $this->ensureResponseMatches($authenticatorResponse);
        $item = $this->loadStoredContext($authenticatorResponse);
        $options = $item->getPublicKeyCredentialOptions();
        $userEntity = $item->getPublicKeyCredentialUserEntity();

        $verifier = $this;
        if ($credential instanceof SpcCredential) {
            $context = $item->getSpcContext() ?? throw new BadRequestHttpException('No SPC context available.');
            try {
                SpcOptionsValidator::checkDeadline($context, $this->clock);
            } catch (AuthenticatorResponseVerificationException $exception) {
                throw new BadRequestHttpException($exception->getMessage(), $exception);
            }
            $verifier = clone $this;
            $verifier->spcContext = $context;
            $verifier->spcCredential = $credential;
            $verifier->requireBrowserBoundKey = $item->requiresBrowserBoundKey() || $this->requireBrowserBoundKey === true;
        }

        try {
            if (! $this->spc) {
                $this->assertCeremonyOrigin($authenticatorResponse, $item->getCeremonyOrigin());
            }
            $credentialRecord = $verifier->runValidation(
                $request,
                $publicKeyCredential,
                $authenticatorResponse,
                $options,
                $userEntity,
            );
            (! $this->spc || $verifier->spcResult !== null)
                || throw AuthenticatorResponseVerificationException::create('Missing SPC verification result.');
        } catch (Throwable $throwable) {
            if ($this->spc) {
                throw new WebauthnAuthenticationFailureException('SPC verification failed.', previous: $throwable);
            }
            throw new WebauthnAuthenticationFailureException(
                $throwable->getMessage(),
                $publicKeyCredential,
                $authenticatorResponse,
                $options,
                $userEntity,
                $throwable,
            );
        }

        return new WebauthnVerificationResult($credentialRecord, $publicKeyCredential, $userEntity, $verifier->spcResult);
    }

    protected function applyTopOriginOverride(CeremonyStepManagerFactory $factory): void
    {
        if ($this->topOriginValidatorIsOverridden) {
            $this->topOriginValidatorOverride === null
                ? $factory->disableTopOriginValidator()
                : $factory->enableTopOriginValidator($this->topOriginValidatorOverride);
        }
    }

    /**
     * @param CeremonyStepManagerFactory $factory A per-call copy carrying the ceremony-specific overrides.
     */
    protected function resolveSpcVerifier(CeremonyStepManagerFactory $factory): SpcVerifier
    {
        if ($this->allowedOriginsOverride !== null) {
            $factory->setAllowedOrigins($this->allowedOriginsOverride, $this->allowSubdomainsOverride);
        } elseif ($this->allowSubdomainsIsOverridden) {
            $factory->setAllowSubdomains($this->allowSubdomainsOverride);
        }
        // An explicit verifier dispatcher takes precedence. Direct construction otherwise inherits the factory dispatcher.
        if ($this->eventDispatcherIsConfigured) {
            $factory->setEventDispatcher($this->eventDispatcher);
        }
        $verifier = $factory->spcVerifier($this->clock);
        $verifier->setLogger($this->logger);

        return $verifier->withRequiredBrowserBoundKey($this->requireBrowserBoundKey === true);
    }

    abstract protected function ensureResponseMatches(AuthenticatorResponse $response): void;

    abstract protected function ensureOptionsMatch(PublicKeyCredentialOptions $options): void;

    abstract protected function runValidation(
        Request $request,
        PublicKeyCredential $publicKeyCredential,
        AuthenticatorResponse $response,
        PublicKeyCredentialOptions $options,
        ?PublicKeyCredentialUserEntity $userEntity,
    ): CredentialRecord;

    private function loadCredential(Request $request): PublicKeyCredential|SpcCredential
    {
        $request->getContentTypeFormat() === 'json' || throw new BadRequestHttpException(
            'Only JSON content type allowed'
        );
        $content = $request->getContent();
        $content !== '' || throw new BadRequestHttpException('Empty request body');

        try {
            return $this->spc
                ? SpcCredential::fromJson($content, $this->serializer)
                : $this->serializer->deserialize($content, PublicKeyCredential::class, 'json');
        } catch (Throwable $throwable) {
            throw new BadRequestHttpException('Unable to deserialize the request body', $throwable);
        }
    }

    private function loadStoredContext(AuthenticatorResponse $response): Item
    {
        try {
            $item = $this->storage->get($response->clientDataJSON->challenge);
        } catch (Throwable $throwable) {
            throw new BadRequestHttpException('No options found for the given challenge', $throwable);
        }

        $redeemable = $this->spc
            ? $item->getSpcContext() !== null && $item->getScope() === $this->scope
            : $item->isRedeemableBy($this->scope);
        $redeemable || throw new BadRequestHttpException('The options were not issued by this endpoint.');
        $this->ensureOptionsMatch($item->getPublicKeyCredentialOptions());

        return $item;
    }

    /**
     * Second, ceremony-scoped origin check enabled by
     * {@see self::withCeremonyOriginPinning()}. Runs on top of the
     * `CheckAllowedOrigins` ceremony step, never in place of it.
     */
    private function assertCeremonyOrigin(AuthenticatorResponse $response, ?string $ceremonyOrigin): void
    {
        if (! $this->ceremonyOriginPinning) {
            return;
        }

        $ceremonyOrigin !== null || throw AuthenticatorResponseVerificationException::create(
            'Invalid origin. The ceremony was stored without the origin it was started on.'
        );

        $responseOrigin = $response->clientDataJSON->origin;
        self::normalizeOrigin($ceremonyOrigin) === self::normalizeOrigin(
            $responseOrigin
        ) || throw AuthenticatorResponseVerificationException::create(sprintf(
            'Invalid origin. The response was produced on "%s" but the ceremony was started on "%s".',
            $responseOrigin,
            $ceremonyOrigin,
        ));
    }

    /**
     * Lowercases the scheme and the host and drops the default port so that
     * `https://example.com:443` and `https://Example.com` compare equal.
     * Non-URL facet identifiers are returned untouched: they never match an
     * HTTP origin, which is the intended outcome under pinning.
     */
    private static function normalizeOrigin(string $origin): string
    {
        $parsed = parse_url($origin);
        if (! is_array($parsed) || ! isset($parsed['scheme'], $parsed['host'])) {
            return $origin;
        }

        $scheme = strtolower($parsed['scheme']);
        $host = strtolower($parsed['host']);
        $port = $parsed['port'] ?? null;
        $defaultPorts = [
            'https' => 443,
            'http' => 80,
        ];
        if ($port === null || (isset($defaultPorts[$scheme]) && $port === $defaultPorts[$scheme])) {
            return sprintf('%s://%s', $scheme, $host);
        }

        return sprintf('%s://%s:%d', $scheme, $host, $port);
    }
}
