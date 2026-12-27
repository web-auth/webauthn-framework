<?php

declare(strict_types=1);

namespace Webauthn\Tests\Bundle\Functional;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Webauthn\Bundle\Security\Guesser\RequestBodyUserEntityGuesser;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;

/**
 * Registration options endpoint of the test application, built with the options helpers as an application does since
 * the "webauthn" firewall is removed. The user entity is guessed from the username and display name of the request
 * body, and the options are stored for the authenticator of the application that returns a WebauthnPassport.
 */
final readonly class RegistrationOptionsController
{
    public function __construct(
        private WebauthnOptionsResponse $options,
        private RequestBodyUserEntityGuesser $userEntityGuesser,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        return $this->options
            ->forCreation($request->getHost(), $this->userEntityGuesser)
            ->build($request);
    }
}
