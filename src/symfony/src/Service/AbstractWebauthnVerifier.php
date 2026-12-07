<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use function is_array;
use LogicException;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use function sprintf;
use function strtolower;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AuthenticatorResponse;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\CeremonyStep\TopOriginValidator;
use Webauthn\CredentialRecord;
use Webauthn\Event\CanDispatchEvents;
use Webauthn\Event\NullEventDispatcher;
use Webauthn\Exception\AuthenticatorResponseVerificationException;
use Webauthn\MetadataService\CanLogData;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialUserEntity;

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

    protected bool $ceremonyOriginPinning = false;

    protected ?TopOriginValidator $topOriginValidatorOverride = null;

    protected bool $topOriginValidatorIsOverridden = false;

    protected string $scope = AbstractWebauthnOptionsBuilder::DEFAULT_SCOPE;

    protected LoggerInterface $logger;

    protected EventDispatcherInterface $eventDispatcher;

    public function __construct(
        protected readonly SerializerInterface $serializer,
        protected OptionsStorage $storage,
    ) {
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
    }

    /**
     * Set the accepted origins for this single verification. Without them,
     * the verifier only accepts an HTTPS origin on the host of the request.
     * The setting is scoped to the current verifier instance: the underlying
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

        return $clone;
    }

    /**
     * Require the response to be produced on the very origin the ceremony was
     * started on, on top of the configured allow list.
     *
     * Origins that share a Relying Party ID rarely share a trust level: an
     * assertion phished on a low-trust origin (an XSS on a marketing site, a
     * customer-controlled subdomain) is otherwise replayable against a
     * high-trust origin of the same allow list. Pinning closes that replay
     * window by comparing `clientDataJSON.origin` with the origin recorded when
     * the options were generated.
     *
     * The check is additive: the configured allow list still runs first, so
     * enabling pinning can only narrow what is accepted, never widen it.
     *
     * Fails closed: a ceremony stored without an origin (options generated by a
     * previous version of the bundle and still in the cache, or by a custom
     * code path that builds the `Item` itself) is rejected. Native app facets
     * (`android:apk-key-hash:...`) and flows whose options request and
     * ceremony do not share an origin must keep pinning disabled.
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

    public function verify(Request $request): WebauthnVerificationResult
    {
        [$publicKeyCredential, $authenticatorResponse] = $this->loadCredential($request);
        [$options, $userEntity, $ceremonyOrigin] = $this->loadStoredContext($authenticatorResponse);

        try {
            $this->assertCeremonyOrigin($authenticatorResponse, $ceremonyOrigin);
            $credentialRecord = $this->runValidation(
                $request,
                $publicKeyCredential,
                $authenticatorResponse,
                $options,
                $userEntity,
            );
        } catch (Throwable $throwable) {
            throw new WebauthnAuthenticationFailureException(
                $throwable->getMessage(),
                $publicKeyCredential,
                $authenticatorResponse,
                $options,
                $userEntity,
                $throwable,
            );
        }

        return new WebauthnVerificationResult($credentialRecord, $publicKeyCredential, $userEntity);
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

    /**
     * @return array{PublicKeyCredential, AuthenticatorResponse}
     */
    private function loadCredential(Request $request): array
    {
        $request->getContentTypeFormat() === 'json' || throw new BadRequestHttpException(
            'Only JSON content type allowed'
        );
        $content = $request->getContent();
        $content !== '' || throw new BadRequestHttpException('Empty request body');

        try {
            $publicKeyCredential = $this->serializer->deserialize($content, PublicKeyCredential::class, 'json');
        } catch (Throwable $throwable) {
            throw new BadRequestHttpException('Unable to deserialize the request body', $throwable);
        }

        $response = $publicKeyCredential->response;
        $this->ensureResponseMatches($response);

        return [$publicKeyCredential, $response];
    }

    /**
     * @return array{PublicKeyCredentialOptions, ?PublicKeyCredentialUserEntity, ?string}
     */
    private function loadStoredContext(AuthenticatorResponse $response): array
    {
        try {
            $item = $this->storage->get($response->clientDataJSON->challenge);
        } catch (Throwable $throwable) {
            throw new BadRequestHttpException('No options found for the given challenge', $throwable);
        }

        $item->isRedeemableBy($this->scope) || throw new BadRequestHttpException(
            'The options were not issued by this endpoint.'
        );
        $options = $item->getPublicKeyCredentialOptions();
        $this->ensureOptionsMatch($options);

        return [$options, $item->getPublicKeyCredentialUserEntity(), $item->getCeremonyOrigin()];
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
