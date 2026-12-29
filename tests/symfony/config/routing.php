<?php

declare(strict_types=1);

use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Webauthn\Tests\Bundle\Functional\AdminController;
use Webauthn\Tests\Bundle\Functional\HomeController;
use Webauthn\Tests\Bundle\Functional\ManageController;
use Webauthn\Tests\Bundle\Functional\RegistrationOptionsController;
use Webauthn\Tests\Bundle\Functional\SecurityController;

return static function (RoutingConfigurator $routes): void {
    // Webauthn Dynamic routes
    $routes->import('@WebauthnBundle/Resources/config/routing.php');

    $routes->add('app_logout', '/logout')
        ->controller([SecurityController::class, 'logout'])
        ->methods(['POST']);

    // Home
    $routes->add('app_home', '/')
        ->controller([HomeController::class, 'home'])
        ->methods(['GET']);

    // Login
    $routes->add('app_login', '/login')
        ->controller([HomeController::class, 'login'])
        ->methods(['GET', 'POST']);

    // Registration options, built with the options helpers
    $routes->add('app_register_options', '/api/register/options')
        ->controller(RegistrationOptionsController::class)
        ->methods(['POST']);

    // Admin
    $routes->add('app_admin', '/admin')
        ->controller([AdminController::class, 'admin'])
        ->methods(['GET']);

    // Admin
    $routes->add('app_manage', '/manage/{foo}')
        ->controller([ManageController::class, 'manage'])
        ->methods(['GET']);
};
