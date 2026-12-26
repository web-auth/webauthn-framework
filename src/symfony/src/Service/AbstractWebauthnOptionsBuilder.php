<?php

declare(strict_types=1);

namespace Webauthn\Bundle\Service;

use function count;
use function is_array;
use LogicException;
use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Serializer\Encoder\JsonEncoder;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Security\Guesser\UserEntityGuesser;
use Webauthn\Bundle\Security\Storage\Item;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SpcOptionsStorage;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialOptions;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SecurePaymentConfirmation\SpcContext;
use Webauthn\SecurePaymentConfirmation\SpcOptionsValidator;

/**
 * Common skeleton shared by {@see WebauthnCreationOptionsBuilder} and
 * {@see WebauthnRequestOptionsBuilder}. Holds the state and the build pipeline
 * pieces that do not depend on whether the ceremony is registration or
 * assertion: challenge length, timeout, attestation conveyance, attestation
 * formats, extensions, hints, the optional client override policy, the option
 * storage and the JSON serialization step.
 *
 * The stored options carry a scope, {@see self::DEFAULT_SCOPE} unless
 * {@see self::withScope()} narrows it, and only a verifier bound to the same
 * scope redeems them. The endpoints of the firewall and of the `controllers`
 * section refuse them, and the verifiers refuse the options issued by those
 * endpoints, so that a challenge obtained from one endpoint cannot be
 * redeemed against the requirements of another (user verification,
 * attestation conveyance, allowed credentials).
 */
abstract class AbstractWebauthnOptionsBuilder
{
    public const DEFAULT_SCOPE = 'helpers';

    protected ?string $attestation = null;

    /**
     * @var list<string>
     */
    protected array $attestationFormats = [];

    protected ?AuthenticationExtensions $extensions = null;

    /**
     * @var list<string>
     */
    protected array $hints = [];

    protected ?int $timeout = null;

    protected int $challengeLength = 32;

    protected ?ClientOverridePolicy $clientOverridePolicy = null;

    protected string $scope = self::DEFAULT_SCOPE;

    protected ?SpcContext $spcContext = null;

    private ?bool $requireBrowserBoundKey = null;

    private readonly ClockInterface $clock;

    public function __construct(
        protected OptionsStorage $storage,
        protected readonly SerializerInterface $serializer,
        protected readonly ValidatorInterface $validator,
        protected CredentialRecordRepositoryInterface $credentialRepository,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new NativeClock();
    }

    /**
     * Override the bundle's `OptionsStorage` for this single options build.
     * Useful for multi-tenant setups where some routes write challenges to a
     * different cache than the global default.
     */
    public function withOptionsStorage(OptionsStorage $storage): static
    {
        $clone = clone $this;
        $clone->storage = $storage;

        return $clone;
    }

    /**
     * Override the bundle's `CredentialRecordRepositoryInterface` for this
     * single options build (e.g. multi-tenant lookup of a user's existing
     * credentials from a tenant-scoped store).
     */
    public function withCredentialRepository(CredentialRecordRepositoryInterface $repository): static
    {
        $clone = clone $this;
        $clone->credentialRepository = $repository;

        return $clone;
    }

    public function withAttestation(?string $attestation): static
    {
        $clone = clone $this;
        $clone->attestation = $attestation;

        return $clone;
    }

    /**
     * @param list<string> $formats
     */
    public function withAttestationFormats(array $formats): static
    {
        $clone = clone $this;
        $clone->attestationFormats = array_values($formats);

        return $clone;
    }

    /**
     * @param list<AuthenticationExtension> $extensions
     */
    public function withExtensions(array $extensions): static
    {
        $clone = clone $this;
        $clone->extensions = AuthenticationExtensions::create($extensions);

        return $clone;
    }

    /**
     * @param list<string> $hints
     */
    public function withHints(array $hints): static
    {
        $clone = clone $this;
        $clone->hints = array_values($hints);

        return $clone;
    }

    public function withTimeout(?int $timeout): static
    {
        $clone = clone $this;
        $clone->timeout = $timeout;

        return $clone;
    }

    public function withChallengeLength(int $length): static
    {
        $length >= 1 || throw new LogicException('Challenge length must be >= 1.');
        $clone = clone $this;
        $clone->challengeLength = $length;

        return $clone;
    }

    public function withClientOverrides(ClientOverridePolicy $policy): static
    {
        $clone = clone $this;
        $clone->clientOverridePolicy = $policy;

        return $clone;
    }

    /**
     * Binds the stored options to the scope of this endpoint. The verifier of
     * the matching result endpoint must be given the same scope, see
     * {@see AbstractWebauthnVerifier::withScope()}. Give each pair of endpoints
     * whose requirements differ a scope of its own: two pairs that share a
     * scope accept each other's challenges.
     */
    public function withScope(string $scope): static
    {
        $scope !== '' || throw new LogicException('The scope must not be empty.');
        $clone = clone $this;
        $clone->scope = $scope;

        return $clone;
    }

    /**
     * Bind the options to an application-authorized SPC ceremony with a dedicated scope.
     * The configured options store must implement {@see SpcOptionsStorage}.
     * At an HTTP boundary, return a generic failure and keep exception details out of request logs.
     */
    public function withSpc(SpcContext $context): static
    {
        $clone = clone $this;
        $clone->spcContext = $context;

        return $clone;
    }

    /**
     * Store the proof requirement with this SPC issuance. The verifier may independently require proof.
     */
    public function withRequiredBrowserBoundKey(bool $required = true): static
    {
        $clone = clone $this;
        $clone->requireBrowserBoundKey = $required;

        return $clone;
    }

    public function build(Request $request): JsonResponse
    {
        $context = $this->spcContext;
        ($context !== null || $this->requireBrowserBoundKey === null)
            || throw new LogicException('A browser-bound key policy requires SPC options.');
        if ($context !== null) {
            $this->scope !== self::DEFAULT_SCOPE || throw new LogicException('SPC requires a dedicated options scope.');
            $this->storage instanceof SpcOptionsStorage || throw new LogicException('SPC requires an SPC-compatible options store.');
            $this->clientOverridePolicy === null || throw new LogicException('SPC options do not allow client overrides.');
            SpcOptionsValidator::checkDeadline($context, $this->clock);
        }

        $userEntity = $this->resolveUserEntity($request);
        $optionsRequest = $this->shouldParseClientRequest() ? $this->parseClientRequest($request) : null;
        $options = $this->assembleOptions($request, $userEntity, $optionsRequest);
        $item = Item::create($options, $userEntity, $request->getSchemeAndHttpHost())->withScope($this->scope);
        if ($context !== null) {
            SpcOptionsValidator::checkCommonOptions($options);
            if ($options instanceof PublicKeyCredentialCreationOptions) {
                SpcOptionsValidator::checkRegistrationOptions($options, $request->getHost(), $context);
            } elseif ($options instanceof PublicKeyCredentialRequestOptions) {
                $payment = SpcOptionsValidator::paymentTerms($options, $context)->toExtension();
                $options->extensions = clone $options->extensions;
                $options->extensions['payment'] = $payment;
            } else {
                throw new LogicException('Unsupported SPC options.');
            }
            $item = $item->withSpc($context)->withRequiredBrowserBoundKey($this->requireBrowserBoundKey ?? false);
        } else {
            $this->storage->store($item);
        }

        $response = new JsonResponse(
            $this->serializer->serialize($options, JsonEncoder::FORMAT, [
                AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            ]),
            json: true,
        );
        if ($context !== null) {
            SpcOptionsValidator::checkDeadline($context, $this->clock);
            $this->storage->store($item);
        }

        return $response;
    }

    /**
     * Hook used by {@see self::build()} to decide whether the request body is
     * worth parsing into the ceremony-specific DTO. Returns `true` when a
     * client override policy is attached; subclasses can override to opt in
     * for additional reasons (e.g. anti-enumeration via a fake credential
     * generator on the request side).
     */
    protected function shouldParseClientRequest(): bool
    {
        return $this->clientOverridePolicy !== null;
    }

    abstract protected function resolveUserEntity(Request $request): ?PublicKeyCredentialUserEntity;

    abstract protected function parseClientRequest(Request $request): object;

    abstract protected function assembleOptions(
        Request $request,
        ?PublicKeyCredentialUserEntity $userEntity,
        ?object $optionsRequest,
    ): PublicKeyCredentialOptions;

    /**
     * Normalises an `entity-or-guesser` constructor argument: a `UserEntityGuesser`
     * is invoked against the current request, anything else (entity or null) is
     * returned as-is.
     */
    final protected static function resolveStaticOrGuessed(
        PublicKeyCredentialUserEntity|UserEntityGuesser|null $userOrGuesser,
        Request $request,
    ): ?PublicKeyCredentialUserEntity {
        return $userOrGuesser instanceof UserEntityGuesser
            ? $userOrGuesser->findUserEntity($request)
            : $userOrGuesser;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $dtoClass
     *
     * @return T
     */
    final protected function parseDto(Request $request, string $dtoClass): object
    {
        $request->getContentTypeFormat() === 'json' || throw new BadRequestHttpException(
            'Only JSON content type allowed'
        );
        $content = $request->getContent();

        $dto = $content === ''
            ? new $dtoClass()
            : $this->serializer->deserialize($content, $dtoClass, JsonEncoder::FORMAT, [
                AbstractObjectNormalizer::DISABLE_TYPE_ENFORCEMENT => true,
            ]);

        $violations = $this->validator->validate($dto);
        if (count($violations) > 0) {
            $messages = [];
            foreach ($violations as $violation) {
                $messages[] = $violation->getPropertyPath() . ': ' . $violation->getMessage();
            }
            throw new BadRequestHttpException(implode("\n", $messages));
        }

        return $dto;
    }

    /**
     * Extensions sent by the client, merged into the extensions set by the server: the client may add extensions the
     * server did not set, never remove nor replace one of them, see
     * {@see ClientOverridePolicy::getEffectiveExtensions()}. `null` when the policy does not let the client override
     * the extensions or when it sent none, so that the caller keeps its own extensions.
     *
     * @param array<string, mixed>|null $clientExtensions
     */
    final protected function mergeExtensions(
        ?array $clientExtensions,
        ClientOverridePolicy $policy,
        ?AuthenticationExtensions $serverExtensions,
    ): ?AuthenticationExtensions {
        if (! $policy->canOverride('extensions') || ! is_array($clientExtensions)) {
            return null;
        }

        return $policy->getEffectiveExtensions(
            $clientExtensions,
            $serverExtensions ?? AuthenticationExtensions::create()
        );
    }
}
