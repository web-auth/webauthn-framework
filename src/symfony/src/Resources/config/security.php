<?php

declare(strict_types=1);

use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;
use Webauthn\Bundle\Security\Authentication\WebauthnBadgeListener;
use Webauthn\Bundle\Security\Authorization\Voter\IsUserPresentVoter;
use Webauthn\Bundle\Security\Authorization\Voter\IsUserVerifiedVoter;
use Webauthn\Bundle\Security\Guesser\CurrentUserEntityGuesser;
use Webauthn\Bundle\Security\Guesser\RequestBodyUserEntityGuesser;
use Webauthn\Bundle\Security\Storage\CacheStorage;
use Webauthn\Bundle\Security\Storage\SessionStorage;

return static function (ContainerConfigurator $container): void {
    $service = $container->services()
        ->defaults()
        ->private()
        ->autoconfigure()
        ->autowire()
    ;
    $service->set(IsUserPresentVoter::class)->tag('security.voter');
    $service->set(IsUserVerifiedVoter::class)->tag('security.voter');
    $service->set(SessionStorage::class)->args([service('request_stack')]);
    $service->set(CacheStorage::class)->args([service(CacheItemPoolInterface::class)]);
    $service->set(CurrentUserEntityGuesser::class);
    $service->set(RequestBodyUserEntityGuesser::class);
    $service->set(WebauthnBadgeListener::class)
        ->arg('$userProvider', service('security.user_providers'))
    ;
};
