<?php

declare(strict_types=1);

namespace Webauthn\Bundle\DependencyInjection\Factory\Security;

use function assert;
use function is_array;
use function sprintf;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\AuthenticatorFactoryInterface;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\FirewallListenerFactoryInterface;
use Symfony\Component\Config\Definition\Builder\NodeDefinition;
use Symfony\Component\Config\Definition\Builder\ParentNodeDefinitionInterface;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Webauthn\Bundle\Controller\AssertionControllerFactory;
use Webauthn\Bundle\Controller\AssertionRequestController;
use Webauthn\Bundle\Controller\AttestationControllerFactory;
use Webauthn\Bundle\Controller\AttestationRequestController;
use Webauthn\Bundle\Controller\DummyController;
use Webauthn\Bundle\Controller\DummyControllerFactory;
use Webauthn\Bundle\CredentialOptionsBuilder\ProfileBasedCreationOptionsBuilder;
use Webauthn\Bundle\CredentialOptionsBuilder\ProfileBasedRequestOptionsBuilder;
use Webauthn\Bundle\DependencyInjection\Compiler\DynamicRouteCompilerPass;
use Webauthn\Bundle\Policy\ClientOverridePolicy;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Guesser\RequestBodyUserEntityGuesser;
use Webauthn\Bundle\Security\Handler\DefaultCreationOptionsHandler;
use Webauthn\Bundle\Security\Handler\DefaultFailureHandler;
use Webauthn\Bundle\Security\Handler\DefaultRequestOptionsHandler;
use Webauthn\Bundle\Security\Handler\DefaultSuccessHandler;
use Webauthn\Bundle\Security\Storage\OptionsStorage;
use Webauthn\Bundle\Security\Storage\SessionStorage;
use Webauthn\Bundle\Service\PublicKeyCredentialCreationOptionsFactory;
use Webauthn\Bundle\Service\PublicKeyCredentialRequestOptionsFactory;
use Webauthn\FakeCredentialGenerator;

final readonly class WebauthnFactory implements FirewallListenerFactoryInterface, AuthenticatorFactoryInterface
{
    public const AUTHENTICATION_PROVIDER_KEY = 'webauthn';

    public const AUTHENTICATOR_ID_PREFIX = 'security.authenticator.webauthn.';

    public const AUTHENTICATOR_DEFINITION_ID = 'webauthn.security.authenticator';

    public const DEFAULT_SESSION_STORAGE_SERVICE = SessionStorage::class;

    public const DEFAULT_SUCCESS_HANDLER_SERVICE = DefaultSuccessHandler::class;

    public const DEFAULT_FAILURE_HANDLER_SERVICE = DefaultFailureHandler::class;

    public const DEFAULT_LOGIN_OPTIONS_METHOD = Request::METHOD_POST;

    public const DEFAULT_LOGIN_OPTIONS_PATH = '/login/options';

    public const DEFAULT_LOGIN_RESULT_METHOD = Request::METHOD_POST;

    public const DEFAULT_LOGIN_RESULT_PATH = '/login';

    public const DEFAULT_REQUEST_OPTIONS_HANDLER_SERVICE = DefaultRequestOptionsHandler::class;

    public const DEFAULT_REGISTER_OPTIONS_METHOD = Request::METHOD_POST;

    public const DEFAULT_REGISTER_OPTIONS_PATH = '/register/options';

    public const DEFAULT_REGISTER_RESULT_METHOD = Request::METHOD_POST;

    public const DEFAULT_REGISTER_RESULT_PATH = '/register';

    public const DEFAULT_CREATION_OPTIONS_HANDLER_SERVICE = DefaultCreationOptionsHandler::class;

    public const FIREWALL_CONFIG_ID_PREFIX = 'security.firewall_config.webauthn.';

    public const AUTHENTICATOR_ATTESTATION_RESPONSE_VALIDATOR_ID_PREFIX = 'security.authenticator_attestation_response_validator.webauthn.';

    public const AUTHENTICATOR_ASSERTION_RESPONSE_VALIDATOR_ID_PREFIX = 'security.authenticator_assertion_response_validator.webauthn.';

    public const CEREMONY_STEP_MANAGER_ID_PREFIX = 'security.ceremony_step_manager.webauthn.';

    public const FIREWALL_CONFIG_DEFINITION_ID = 'webauthn.security.firewall_config';

    private const PRIORITY = 0;

    public function __construct(
        private WebauthnServicesFactory $servicesFactory,
    ) {
    }

    public function getPriority(): int
    {
        return self::PRIORITY;
    }

    public function getKey(): string
    {
        return self::AUTHENTICATION_PROVIDER_KEY;
    }

    /**
     * The "provider" node is the one Symfony reads to give the authenticator a user provider other than the one of its
     * firewall. The deprecated "user_provider" node, which was never read, is copied to it when "provider" is not set.
     *
     * The authenticator itself has been deprecated since 5.2.0 in favor of an authenticator of the application that
     * returns a WebauthnPassport, and is removed in 6.0.0. The documentation announced it; a firewall that declares it
     * now raises the notice.
     */
    public function addConfiguration(NodeDefinition $builder): void
    {
        assert($builder instanceof ParentNodeDefinitionInterface);

        $builder->setDeprecated(
            'web-auth/webauthn-symfony-bundle',
            '5.2.0',
            'The "%node%" authenticator of the firewall at path "%path%" is deprecated and will be removed in 6.0.0. Write an authenticator that returns a "Webauthn\\Bundle\\Security\\Authentication\\WebauthnPassport" and build its options endpoints with the autowired "Webauthn\\Bundle\\Service\\WebauthnOptionsResponse"; see the "Firewall" and "Options Helpers" documentation.'
        );

        $builder
            ->beforeNormalization()
            ->ifTrue(
                static fn (mixed $config): bool => is_array($config)
                    && isset($config['user_provider'])
                    && ! isset($config['provider'])
            )
            ->then(static function (array $config): array {
                $config['provider'] = $config['user_provider'];

                return $config;
            })
            ->end();

        $builder
            ->children()
            ->scalarNode('provider')
            ->info('The user provider the credentials of this firewall sign in with. Defaults to the one of the firewall.')
            ->end()
            ->scalarNode('user_provider')
            ->setDeprecated(
                'web-auth/webauthn-symfony-bundle',
                '5.4.0',
                'The child node "%node%" at path "%path%" is deprecated. Please use "provider" instead.'
            )
            ->defaultNull()
            ->end()
            ->scalarNode('options_storage')
            ->setDeprecated(
                'web-auth/webauthn-symfony-bundle',
                '5.2.0',
                'The child node "%node%" at path "%path%" is deprecated. Please use the root option "options_storage" instead.'
            )
            ->defaultNull()
            ->end()
            ->scalarNode('success_handler')
            ->defaultValue(self::DEFAULT_SUCCESS_HANDLER_SERVICE)
            ->end()
            ->scalarNode('failure_handler')
            ->defaultValue(self::DEFAULT_FAILURE_HANDLER_SERVICE)
            ->end()
            ->arrayNode('secured_rp_ids')
            ->setDeprecated(
                'web-auth/webauthn-symfony-bundle',
                '5.2.0',
                'The "secured_rp_ids" node is deprecated. Please use "allowed_origins" and "allow_subdomains" instead.'
            )
            ->treatFalseLike([])
            ->treatTrueLike([])
            ->treatNullLike([])
            ->useAttributeAsKey('name')
            ->scalarPrototype()
            ->end()
            ->end()
            ->arrayNode('authentication')
            ->canBeDisabled()
            ->children()
            ->scalarNode('profile')
            ->defaultValue('default')
            ->end()
            ->scalarNode('options_builder')
            ->defaultNull()
            ->end()
            ->arrayNode('routes')
            ->addDefaultsIfNotSet()
            ->children()
            ->scalarNode('host')
            ->defaultNull()
            ->end()
            ->scalarNode('options_method')
            ->defaultValue(self::DEFAULT_LOGIN_OPTIONS_METHOD)
            ->end()
            ->scalarNode('options_path')
            ->defaultValue(self::DEFAULT_LOGIN_OPTIONS_PATH)
            ->end()
            ->scalarNode('result_method')
            ->defaultValue(self::DEFAULT_LOGIN_RESULT_METHOD)
            ->end()
            ->scalarNode('result_path')
            ->defaultValue(self::DEFAULT_LOGIN_RESULT_PATH)
            ->end()
            ->end()
            ->end()
            ->scalarNode('options_handler')
            ->defaultValue(self::DEFAULT_REQUEST_OPTIONS_HANDLER_SERVICE)
            ->end()
            ->end()
            ->end()
            ->arrayNode('registration')
            ->canBeEnabled()
            ->children()
            ->booleanNode('hide_existing_credentials')
            ->defaultTrue()
            ->end()
            ->scalarNode('profile')
            ->defaultValue('default')
            ->end()
            ->scalarNode('options_builder')
            ->defaultNull()
            ->end()
            ->arrayNode('routes')
            ->addDefaultsIfNotSet()
            ->children()
            ->scalarNode('host')
            ->defaultNull()
            ->end()
            ->scalarNode('options_method')
            ->defaultValue(self::DEFAULT_REGISTER_OPTIONS_METHOD)
            ->end()
            ->scalarNode('options_path')
            ->defaultValue(self::DEFAULT_REGISTER_OPTIONS_PATH)
            ->end()
            ->scalarNode('result_method')
            ->defaultValue(self::DEFAULT_REGISTER_RESULT_METHOD)
            ->end()
            ->scalarNode('result_path')
            ->defaultValue(self::DEFAULT_REGISTER_RESULT_PATH)
            ->end()
            ->end()
            ->end()
            ->scalarNode('options_handler')
            ->defaultValue(self::DEFAULT_CREATION_OPTIONS_HANDLER_SERVICE)
            ->end()
            ->end()
            ->end()
            ->end();
    }

    /**
     * Creates the authenticator service(s) for the provided configuration.
     *
     * @param array{secured_rp_ids: array<string>, success_handler: string, failure_handler: string, options_storage: string|null, authentication: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}, registration: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, hide_existing_credentials: bool, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}} $config
     * @return string The authenticator service ID to be used by the firewall
     */
    public function createAuthenticator(
        ContainerBuilder $container,
        string $firewallName,
        array $config,
        string $userProviderId
    ): string {
        $firewallConfigId = $this->servicesFactory->createWebauthnFirewallConfig($container, $firewallName, $config);
        $authenticatorAssertionResponseValidatorId = $this->servicesFactory->createAuthenticatorAssertionResponseValidator(
            $container,
            $firewallName,
            // @deprecated Will be removed in 6.0.0
            $config['secured_rp_ids']
        );
        $authenticatorAttestationResponseValidatorId = $this->servicesFactory->createAuthenticatorAttestationResponseValidator(
            $container,
            $firewallName,
            // @deprecated Will be removed in 6.0.0
            $config['secured_rp_ids']
        );

        $this->createAssertionControllersAndRoutes($container, $firewallName, $config);
        $this->createAttestationControllersAndRoutes($container, $firewallName, $config);

        return $this->createAuthenticatorService(
            $container,
            $firewallName,
            $userProviderId,
            $config['success_handler'],
            $config['failure_handler'],
            $firewallConfigId,
            $config['options_storage'],
            $authenticatorAssertionResponseValidatorId,
            $authenticatorAttestationResponseValidatorId
        );
    }

    /**
     * Creates the firewall listener services for the provided configuration.
     *
     * @param array<array-key, mixed> $config
     * @return string[] The listener service IDs to be used by the firewall
     */
    public function createListeners(ContainerBuilder $container, string $firewallName, array $config): array
    {
        return [];
    }

    private function createAuthenticatorService(
        ContainerBuilder $container,
        string $firewallName,
        string $userProviderId,
        string $successHandlerId,
        string $failureHandlerId,
        string $firewallConfigId,
        null|string $optionsStorageId,
        string $authenticatorAssertionResponseValidatorId,
        string $authenticatorAttestationResponseValidatorId
    ): string {
        $authenticatorId = self::AUTHENTICATOR_ID_PREFIX . $firewallName;
        $container
            ->setDefinition($authenticatorId, new ChildDefinition(self::AUTHENTICATOR_DEFINITION_ID))
            ->replaceArgument(0, new Reference($firewallConfigId))
            ->replaceArgument(1, new Reference($userProviderId))
            ->replaceArgument(2, new Reference($successHandlerId))
            ->replaceArgument(3, new Reference($failureHandlerId))
            ->replaceArgument(4, new Reference($optionsStorageId ?? OptionsStorage::class))
            ->replaceArgument(8, new Reference($authenticatorAssertionResponseValidatorId))
            ->replaceArgument(9, new Reference($authenticatorAttestationResponseValidatorId))
            ->replaceArgument(10, self::getOptionsScope($firewallName))
            ->addMethodCall('setLogger', [new Reference('webauthn.logger')]);

        return $authenticatorId;
    }

    /**
     * @param array{options_storage: string|null, failure_handler: string, authentication: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}} $config
     */
    private function createAssertionControllersAndRoutes(
        ContainerBuilder $container,
        string $firewallName,
        array $config
    ): void {
        if ($config['authentication']['enabled'] === false) {
            return;
        }
        $optionsBuilderId = $this->getAssertionOptionsBuilderId($container, $firewallName, $config['authentication']);

        $this->createAssertionRequestControllerAndRoute(
            $container,
            $firewallName,
            $config['authentication']['routes']['options_method'],
            $config['authentication']['routes']['options_path'],
            $config['authentication']['routes']['host'],
            $optionsBuilderId,
            $config['options_storage'],
            $config['authentication']['options_handler'],
            $config['failure_handler'],
        );
        if ($config['authentication']['routes']['result_path'] !== null) {
            $this->createResponseControllerAndRoute(
                $container,
                $firewallName,
                'request',
                $config['authentication']['routes']['result_method'],
                $config['authentication']['routes']['result_path'],
                $config['authentication']['routes']['host']
            );
        }
    }

    /**
     * @param array{options_storage: string|null, failure_handler: string, registration: array{enabled: bool, profile: string, options_builder: string|null, options_handler: string, hide_existing_credentials: bool, routes: array{host: string|null, options_method: string, options_path: string, result_method: string, result_path: string|null}}} $config
     */
    private function createAttestationControllersAndRoutes(
        ContainerBuilder $container,
        string $firewallName,
        array $config
    ): void {
        if ($config['registration']['enabled'] === false) {
            return;
        }
        $optionsBuilderId = $this->getAttestationOptionsBuilderId($container, $firewallName, $config['registration']);

        $this->createAttestationRequestControllerAndRoute(
            $container,
            $firewallName,
            $config['registration']['routes']['options_method'],
            $config['registration']['routes']['options_path'],
            $config['registration']['routes']['host'],
            $optionsBuilderId,
            $config['options_storage'],
            $config['registration']['options_handler'],
            $config['failure_handler'],
            $config['registration']['hide_existing_credentials'],
        );
        if ($config['registration']['routes']['result_path'] !== null) {
            $this->createResponseControllerAndRoute(
                $container,
                $firewallName,
                'creation',
                $config['registration']['routes']['result_method'],
                $config['registration']['routes']['result_path'],
                $config['registration']['routes']['host']
            );
        }
    }

    private function createAssertionRequestControllerAndRoute(
        ContainerBuilder $container,
        string $firewallName,
        string $method,
        string $path,
        ?string $host,
        string $optionsBuilderId,
        null|string $optionsStorageId,
        string $optionsHandlerId,
        string $failureHandlerId,
    ): void {
        $controller = (new Definition(AssertionRequestController::class))
            ->setFactory([new Reference(AssertionControllerFactory::class), 'createRequestController'])
            ->setArguments([
                new Reference($optionsBuilderId),
                new Reference($optionsStorageId ?? OptionsStorage::class),
                new Reference($optionsHandlerId),
                new Reference($failureHandlerId),
                self::getOptionsScope($firewallName),
            ]);
        $this->createControllerAndRoute(
            $container,
            $controller,
            'request',
            'options',
            $firewallName,
            $method,
            $path,
            $host
        );
    }

    private function createAttestationRequestControllerAndRoute(
        ContainerBuilder $container,
        string $firewallName,
        string $method,
        string $path,
        ?string $host,
        string $optionsBuilderId,
        null|string $optionsStorageId,
        string $optionsHandlerId,
        string $failureHandlerId,
        bool $hideExistingCredentials,
    ): void {
        $controller = (new Definition(AttestationRequestController::class))
            ->setFactory([new Reference(AttestationControllerFactory::class), 'createRequestController'])
            ->setArguments([
                new Reference($optionsBuilderId),
                new Reference(RequestBodyUserEntityGuesser::class),
                new Reference($optionsStorageId ?? OptionsStorage::class),
                new Reference($optionsHandlerId),
                new Reference($failureHandlerId),
                $hideExistingCredentials,
                self::getOptionsScope($firewallName),
            ]);
        $this->createControllerAndRoute(
            $container,
            $controller,
            'creation',
            'options',
            $firewallName,
            $method,
            $path,
            $host
        );
    }

    private function createResponseControllerAndRoute(
        ContainerBuilder $container,
        string $firewallName,
        string $action,
        string $method,
        string $path,
        ?string $host
    ): void {
        $controller = (new Definition(DummyController::class))
            ->setFactory([new Reference(DummyControllerFactory::class), 'create']);
        $this->createControllerAndRoute(
            $container,
            $controller,
            $action,
            'result',
            $firewallName,
            $method,
            $path,
            $host
        );
    }

    private function createControllerAndRoute(
        ContainerBuilder $container,
        Definition $controller,
        string $name,
        string $operation,
        string $firewallName,
        string $method,
        string $path,
        ?string $host
    ): void {
        $controller
            ->addTag('controller.service_arguments')
            ->addTag(DynamicRouteCompilerPass::TAG, [
                'method' => $method,
                'path' => $path,
                'host' => $host,
            ])
            ->setPublic(true);

        $controllerId = sprintf('webauthn.controller.security.%s.%s.%s', $firewallName, $name, $operation);

        $container->setDefinition($controllerId, $controller);
    }

    /**
     * @param array{options_builder: string|null, profile: string} $config
     */
    private function getAssertionOptionsBuilderId(
        ContainerBuilder $container,
        string $firewallName,
        array $config
    ): string {
        if ($config['options_builder'] !== null) {
            return $config['options_builder'];
        }

        $optionsBuilderId = sprintf('webauthn.controller.request.options_builder.firewall.%s', $firewallName);
        $optionsBuilder = (new Definition(ProfileBasedRequestOptionsBuilder::class))
            ->setArguments([
                new Reference(SerializerInterface::class),
                new Reference(ValidatorInterface::class),
                new Reference(PublicKeyCredentialUserEntityRepositoryInterface::class),
                new Reference(CredentialRecordRepositoryInterface::class),
                new Reference(PublicKeyCredentialRequestOptionsFactory::class),
                $config['profile'],
                new Reference(FakeCredentialGenerator::class, ContainerInterface::NULL_ON_INVALID_REFERENCE),
                new Reference(ClientOverridePolicy::class),
            ]);
        $container->setDefinition($optionsBuilderId, $optionsBuilder);

        return $optionsBuilderId;
    }

    /**
     * @param array{options_builder: string|null, profile: string} $config
     */
    private function getAttestationOptionsBuilderId(
        ContainerBuilder $container,
        string $firewallName,
        array $config
    ): string {
        if ($config['options_builder'] !== null) {
            return $config['options_builder'];
        }

        $optionsBuilderId = sprintf('webauthn.controller.creation.options_builder.firewall.%s', $firewallName);
        $optionsBuilder = (new Definition(ProfileBasedCreationOptionsBuilder::class))
            ->setArguments([
                new Reference(SerializerInterface::class),
                new Reference(ValidatorInterface::class),
                new Reference(CredentialRecordRepositoryInterface::class),
                new Reference(PublicKeyCredentialCreationOptionsFactory::class),
                $config['profile'],
                new Reference(ClientOverridePolicy::class),
            ]);
        $container->setDefinition($optionsBuilderId, $optionsBuilder);

        return $optionsBuilderId;
    }

    /**
     * Scope stamped on the options issued by the options endpoints of the firewall, so that its authenticator refuses
     * the options issued by any other endpoint.
     */
    private static function getOptionsScope(string $firewallName): string
    {
        return sprintf('firewall.%s', $firewallName);
    }
}
