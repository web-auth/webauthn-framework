# @web-auth/webauthn-stimulus

WebAuthn Stimulus controllers for passwordless authentication in web applications.

This package provides ready-to-use [Stimulus](https://stimulus.hotwired.dev/) controllers for implementing WebAuthn/FIDO2 authentication (passkeys) in your web applications. It wraps [@simplewebauthn/browser](https://simplewebauthn.dev/) to provide an easy-to-use interface for credential registration and authentication.

The full documentation, with the Symfony integration, is at
[docs.spomky-labs.com/webauthn](https://docs.spomky-labs.com/webauthn/latest/symfony-ux/installation/).

## Features

- 🔐 **Passwordless authentication** with WebAuthn/FIDO2
- 🔑 **Passkey support** (biometrics, security keys, platform authenticators)
- 🎯 **Three specialized controllers**: authentication, registration, and legacy combined
- 🌐 **Browser autofill support** (conditional UI)
- 📱 **Platform authenticator detection** (Face ID, Touch ID, Windows Hello)
- ⚡ **Event-driven architecture** for custom integrations
- 🎨 **Framework agnostic** (works with any Stimulus-enabled app)
- 🟦 **TypeScript ready** (ships ambient `.d.ts` declarations, generated from JSDoc)

## Installation

```bash
npm install @web-auth/webauthn-stimulus
```

### Dependencies

This package requires:

- `@hotwired/stimulus` ^3.0.0
- `@simplewebauthn/browser` ^13.2.0

These are listed as peer dependencies and should be installed in your project.

### Usage with Module Bundlers

With any module bundler (webpack, Vite, esbuild…), import controllers from the package entry point and register them yourself:

```javascript
import { Application } from '@hotwired/stimulus';
import { AuthenticationController, RegistrationController } from '@web-auth/webauthn-stimulus';

const app = Application.start();
app.register('webauthn--authentication', AuthenticationController);
app.register('webauthn--registration', RegistrationController);
```

## Available Controllers

### 1. Authentication Controller (`authentication-controller.js`)

Handles user sign-in with existing credentials.

```html
<form
    data-controller="webauthn--authentication"
    data-webauthn--authentication-options-url-value="/auth/options"
    data-webauthn--authentication-result-url-value="/auth/verify"
    data-webauthn--authentication-conditional-ui-value="true"
    data-action="submit->webauthn--authentication#authenticate">
    <input
        type="text"
        name="username"
        autocomplete="username webauthn"
        data-webauthn--authentication-target="username" />
    <input type="hidden" data-webauthn--authentication-target="result" />
    <button type="submit">Sign In</button>
</form>
```

**Features:**

- Browser autofill support (conditional UI)
- Platform authenticator availability detection
- Flexible result handling (API or form submission)
- Optional redirect after success

### 2. Registration Controller (`registration-controller.js`)

Handles new credential registration (user sign-up).

```html
<form
    data-controller="webauthn--registration"
    data-webauthn--registration-options-url-value="/register/options"
    data-webauthn--registration-result-url-value="/register/verify"
    data-action="submit->webauthn--registration#register">
    <input type="text" name="username" data-webauthn--registration-target="username" />
    <input type="text" name="displayName" data-webauthn--registration-target="displayName" />
    <select name="attestation" data-webauthn--registration-target="attestation">
        <option value="none">None</option>
        <option value="direct">Direct</option>
    </select>
    <input type="hidden" data-webauthn--registration-target="result" />
    <button type="submit">Register</button>
</form>
```

**Features:**

- Configurable attestation level
- Resident key support
- User verification options
- Authenticator attachment preferences
- Auto-register mode (conditional create)

### 3. Legacy Controller (`controller.js`)

Combined controller for backward compatibility. Handles both registration and authentication. Its values are
described in the [Symfony UX documentation](https://docs.spomky-labs.com/webauthn/latest/symfony-ux/user-authentication/).

```html
<form data-controller="webauthn">
    <!-- Registration -->
    <button data-action="webauthn#signup">Sign Up</button>

    <!-- Authentication -->
    <button data-action="webauthn#signin">Sign In</button>
</form>
```

> **Deprecated since 5.3.x**: importing this controller as `@web-auth/webauthn-stimulus/webauthn` is deprecated and will be removed in 6.0. Use the canonical name `@web-auth/webauthn-stimulus` and pull the `WebauthnController` named export instead:
>
> ```javascript
> import { WebauthnController } from '@web-auth/webauthn-stimulus';
> ```

## Signal API helpers (since 5.4)

Three small helpers wrap the [WebAuthn L3 §5.1.10](https://www.w3.org/TR/webauthn-3/#sctn-signal-methods) signal methods. Each one feature-detects the matching `PublicKeyCredential.signalXxx()` static method, silently no-ops on user agents that do not ship it (Firefox, older Safari) and swallows the spec-defined `TypeError` / `SecurityError` so the application flow never breaks.

```javascript
import {
    dispatchUnknownCredential,
    dispatchAllAcceptedCredentials,
    dispatchCurrentUserDetails,
    dispatchSignals,
} from '@web-auth/webauthn-stimulus';

// One-shot dispatch for a single signal:
await dispatchUnknownCredential({ rpId: 'example.com', credentialId: 'aabbcc' });

// Or dispatch a `signals: [{type, options}]` envelope produced server-side
// by `Webauthn\Bundle\Service\WebauthnSignalResponse::withSignals(...)`.
// The Authentication / Registration controllers call this automatically on
// the success response of the `resultUrl` endpoint, so you usually do not
// need to invoke it yourself.
await dispatchSignals(serverResponse);
```

`AuthenticationController`, `RegistrationController` and `WebauthnController` all auto-pickup the `signals` envelope after a successful verify call. Privacy gates per W3C §14.6.3:

- `dispatchUnknownCredential` is safe to expose to an unauthenticated caller (the credential id is one the caller already presented).
- `dispatchAllAcceptedCredentials` and `dispatchCurrentUserDetails` carry PII (full credential id list, user handle plus display strings) and MUST only be emitted for an authenticated user.

## Configuration Values

### Common Values (all controllers)

| Value                | Type    | Description                         | Default                                                   |
| -------------------- | ------- | ----------------------------------- | --------------------------------------------------------- |
| `optionsUrl`         | String  | URL to fetch options from           | `/authentication/options`, `/registration/options`        |
| `resultUrl`          | String  | URL to send result to               | `/authentication/verify`, `/registration/verify`          |
| `submitViaForm`      | Boolean | Submit via form instead of API      | `false`                                                   |
| `successRedirectUri` | String  | Redirect URL after success          | -                                                         |
| `requestHeaders`     | Object  | Headers of the two `fetch` requests | `Content-Type` and `Accept` set to `application/json`     |

### Authentication-specific Values

| Value                 | Type    | Description                  | Default |
| --------------------- | ------- | ---------------------------- | ------- |
| `conditionalUi`       | Boolean | Enable browser autofill      | `false` |
| `verifyAutofillInput` | Boolean | Verify autofill input exists | `true`  |

### Registration-specific Values

| Value          | Type    | Description               | Default |
| -------------- | ------- | ------------------------- | ------- |
| `autoRegister` | Boolean | Enable auto-register mode | `false` |

## Events

The controllers dispatch custom events on their element. The events bubble, so a listener on `document` receives them.

### Authentication and Registration Controllers

The authentication controller prefixes its events with `webauthn:authentication:`, the registration controller with `webauthn:registration:`.

| Event                     | Detail                                                                     | Dispatched                                                   |
| ------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `<prefix>connect`         | `optionsUrl`, `resultUrl`, `supportsPlatformAuthenticator`, `capabilities` | When the controller connects                                 |
| `<prefix>options:request` | `data`                                                                     | Before the options are requested from `optionsUrl`           |
| `<prefix>options:success` | `options`                                                                  | When the options are received                                |
| `<prefix>options:error`   | `response` or `error`                                                      | When the options request fails                               |
| `<prefix>credential`      | `credential`                                                               | When the authenticator answers, before anything is sent      |
| `<prefix>verify:request`  | `credential`, as it is sent to `resultUrl`                                 | Before the credential is sent                                |
| `<prefix>verify:success`  | `result`                                                                   | When `resultUrl` accepts the credential                      |
| `<prefix>verify:error`    | `response` or `error`                                                      | When `resultUrl` refuses the credential or cannot be reached |
| `<prefix>error`           | `error`, plus `code` and `name` for a WebAuthn error                       | When the ceremony fails                                      |
| `webauthn:unsupported`    | none                                                                       | When the ceremony is started in a browser without WebAuthn   |

`capabilities` is the client capability map of `PublicKeyCredential.getClientCapabilities()`. In a browser without that method, it is built from feature detection: `conditionalGet` tells whether conditional mediation is available, and the other capabilities are reported as `false`.

When `submitViaForm` is enabled and the controller has a `result` target, the form is submitted instead of the verify request, so the three `verify` events are not dispatched.

### PRF Results

When the options carry the `prf` extension, `clientExtensionResults.prf.results.first` (and `second`) are encoded as base64url strings on the credential of the `credential` event. They are secrets meant to stay in the browser: since 5.3.15, the controllers leave them out of the request body, of the `result` field and of the `verify:request` event ([GHSA-79w9-wmw2-9hh3](https://github.com/web-auth/webauthn-framework/security/advisories/GHSA-79w9-wmw2-9hh3)). Read them from the `credential` event:

```javascript
document.addEventListener('webauthn:authentication:credential', (event) => {
    const results = event.detail.credential.clientExtensionResults?.prf?.results;
    if (results !== undefined) {
        unlockVault(results.first, results.second);
    }
});
```

`unlockVault()` stands for your own code, typically a base64url decoding followed by HKDF with Web Crypto. The legacy controller does not send the PRF results either.

### Legacy Controller

#### Success Events

- `webauthn:connect` - Controller connected
- `webauthn:options:request` - Options requested
- `webauthn:options:success` - Options received
- `webauthn:authenticator:response` - Authenticator responded
- `webauthn:attestation:success` - Registration successful
- `webauthn:assertion:success` - Authentication successful

#### Error Events

- `webauthn:unsupported` - WebAuthn not supported
- `webauthn:options:failure` - Failed to get options
- `webauthn:attestation:failure` - Registration failed
- `webauthn:assertion:failure` - Authentication failed

#### Event Handling Example

```javascript
document.addEventListener('webauthn:assertion:success', (event) => {
    console.log('Authentication successful!', event.detail);
});

document.addEventListener('webauthn:assertion:failure', (event) => {
    console.error('Authentication failed:', event.detail.exception);
});
```

## Server-Side Integration

Your backend needs to provide two endpoints per operation:

### For Authentication

1. **Options endpoint** (`GET/POST`) - Returns `PublicKeyCredentialRequestOptions`
2. **Verification endpoint** (`POST`) - Verifies the authentication response

### For Registration

1. **Options endpoint** (`GET/POST`) - Returns `PublicKeyCredentialCreationOptions`
2. **Verification endpoint** (`POST`) - Verifies and stores the credential

See [@simplewebauthn/server](https://simplewebauthn.dev/docs/packages/server) for server-side implementation examples.

## Symfony Integration

This npm package is the canonical and only maintained source for the Stimulus controllers — install it from your asset pipeline and register the controllers from your JavaScript code. The package ships a `symfony.importmap` configuration so Symfony AssetMapper resolves the canonical sub-paths (`/authentication`, `/registration`, `/webauthn`) out of the box.

### With Symfony AssetMapper (recommended)

```bash
php bin/console importmap:require @web-auth/webauthn-stimulus
```

Then register the controllers in your Stimulus bootstrap (typically `assets/bootstrap.js` with the default AssetMapper recipe). Use the same `--`-separated identifiers that `stimulus_controller('@web-auth/webauthn-stimulus/...')` produces, so existing Twig helpers keep working unchanged:

```javascript
import { Application } from '@hotwired/stimulus';
import { AuthenticationController, RegistrationController, WebauthnController } from '@web-auth/webauthn-stimulus';

const app = Application.start();
app.register('web-auth--webauthn-stimulus--authentication', AuthenticationController);
app.register('web-auth--webauthn-stimulus--registration', RegistrationController);
app.register('web-auth--webauthn-stimulus', WebauthnController);
```

You can now use the `stimulus_controller()` Twig helper as usual:

```twig
<form {{ stimulus_controller('@web-auth/webauthn-stimulus/authentication') }}>
    {# ... #}
</form>
```

> ⚠️ **Do not declare `@web-auth/webauthn-stimulus` in `assets/controllers.json`.**
> Symfony UX `StimulusBundle` resolves every `controllers.json` entry against an installed Composer package, so adding the npm package there throws
> `Could not find package "web-auth/webauthn-stimulus" referred to from controllers.json.`
> as soon as the deprecated Composer wrapper is removed (the very thing we want). Always register from JavaScript as shown above.

### With Webpack Encore / Vite / any other bundler

Install the package and register the controllers yourself — see [Usage with Module Bundlers](#usage-with-module-bundlers) above. The same `app.register(...)` snippet applies; your bundler will resolve the package via its own module graph.

### Deprecated: the `web-auth/webauthn-stimulus` Composer package

> **Deprecated since 5.3.x — removed in 6.0.0.** The PHP wrapper `web-auth/webauthn-stimulus` is no longer needed: this npm package is the canonical and only maintained source going forward. New projects should not install it; existing projects should migrate to `importmap:require` (or `npm install`) plus the JS-side `app.register(...)` shown above before upgrading to 6.0.0.

For more context and migration steps, see the [migration guide](https://docs.spomky-labs.com/webauthn/latest/migration/from-v5.x-to-v6.0/).

## Browser Support

Requires browsers with WebAuthn support:

- Chrome/Edge 67+
- Firefox 60+
- Safari 13+
- Opera 54+

Check support at runtime:

```javascript
import { browserSupportsWebAuthn } from '@simplewebauthn/browser';

if (browserSupportsWebAuthn()) {
    // Show WebAuthn UI
}
```

## Examples

### With API Verification

```html
<form
    data-controller="webauthn--authentication"
    data-webauthn--authentication-options-url-value="/api/auth/options"
    data-webauthn--authentication-result-url-value="/api/auth/verify"
    data-webauthn--authentication-success-redirect-uri-value="/dashboard">
    <!-- Form fields -->
</form>
```

### With Form Submission

```html
<form
    data-controller="webauthn--registration"
    data-webauthn--registration-options-url-value="/register/options"
    data-webauthn--registration-submit-via-form-value="true">
    <input type="hidden" data-webauthn--registration-target="result" />
    <!-- Form fields -->
</form>
```

### With Browser Autofill

```html
<form data-controller="webauthn--authentication" data-webauthn--authentication-conditional-ui-value="true">
    <input
        type="text"
        name="username"
        autocomplete="username webauthn"
        data-webauthn--authentication-target="username" />
</form>
```

## Development

```bash
# Install dependencies
npm install

# Run tests
npm test

# Lint code
npm run lint

# Format code
npm run format
```

## Resources

- [WebAuthn Guide](https://webauthn.guide/) - Introduction to WebAuthn
- [SimpleWebAuthn Documentation](https://simplewebauthn.dev/) - Library documentation
- [Passkeys.dev](https://passkeys.dev/) - Passkey resources
- [FIDO Alliance](https://fidoalliance.org/) - WebAuthn standards

## License

MIT - See [LICENSE](LICENSE) file for details.

## Contributing

This is a sub-package of the [web-auth/webauthn-framework](https://github.com/web-auth/webauthn-framework) monorepo.

Please submit issues and pull requests to the main repository:

- **Issues**: https://github.com/web-auth/webauthn-framework/issues
- **Pull Requests**: https://github.com/web-auth/webauthn-framework/pulls

## Credits

- **Author**: [Florent Morselli](https://github.com/Spomky)
- **Contributors**: [All contributors](https://github.com/web-auth/webauthn-framework/graphs/contributors)
