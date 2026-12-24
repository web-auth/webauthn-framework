<?php

declare(strict_types=1);

use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Webauthn\Tests\Bundle\Functional\SpcEnrollmentController;

return static function (RoutingConfigurator $routes): void {
    $addCustomPublication = static function () use ($routes): void {
        $routes->add('test.spc.custom_origin_document', '/.well-known/webauthn')
            ->controller('test.spc_origin_document')
            ->host('payment.example.test')
            ->methods(['GET']);
    };
    $environment = $routes->env();
    if ($environment === 'spc_routes_both') {
        $addCustomPublication();
    }
    $routes->import('routing.php');
    if (in_array($environment, ['spc_routes_custom', 'spc_routes_control'], true)) {
        $addCustomPublication();
    }

    $routes->add('test.spc.enrollment.options', '/spc-enrollment/{store}/{policy}/options')
        ->controller([SpcEnrollmentController::class, 'options'])
        ->requirements([
            'store' => 'cache|session',
            'policy' => 'automatic|manual',
        ])
        ->methods(['POST']);
    $routes->add('test.spc.enrollment.result', '/spc-enrollment/{store}/{policy}')
        ->controller([SpcEnrollmentController::class, 'complete'])
        ->requirements([
            'store' => 'cache|session',
            'policy' => 'automatic|manual',
        ])
        ->methods(['POST']);
};
