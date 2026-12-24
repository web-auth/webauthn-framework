# Secure Payment Confirmation fixtures

`manifest.json` describes the expected relying-party outcomes. Every fixture uses disposable user, instrument and transaction data. The generated cases live beside the manifest and the Chrome captures live in `browser/`. Both preserve the original client data as base64url. The generated packed registration and payment assertion include a UTF-8 BOM and an unfamiliar member. The generators use independent, ephemeral keys for the passkey and browser proof. Only public verification material is kept.

Run these commands from the repository root to regenerate candidates intentionally. Verify the resulting fixtures with the PHP and Jest suites before replacing the checked-in cases.

```bash
php tests/generate-spc-registration.php
php tests/generate-spc-replay.php packed-registration > /tmp/packed-registration.json
php tests/generate-spc-replay.php payment-assertion > /tmp/payment-assertion.json
```

The registration generator replaces its checked-in file only after validation. The replay generator writes candidates to standard output. Normal test runs read the fixtures without regenerating them.

The synthetic payment assertion records the expected `PaymentRequest` method data and details separately from the server options. In this expectation, `data.challenge` and each `data.credentialIds` entry use hexadecimal to represent the bytes that the browser receives as buffers. The Symfony test checks the fresh challenge against storage before using the recorded challenge in a comparison copy.

## Chrome replays

The four files in `browser/` were captured on 16 December 2026 using Google Chrome 159.0.8154.58 in headless mode on Linux 7.0.0-48-generic x86_64. The browser, with a disposable profile, served a synthetic RP on `payment.localhost` and an embedding page on `merchant.localhost` over loopback HTTPS. The iframe delegated `payment` and `publickey-credentials-create`.

- Enable Chromium's `SecurePaymentConfirmationBrowser` and `SecurePaymentConfirmationDebug` features and the corresponding Blink runtime features. The probe also enabled `SecurePaymentConfirmationBrowserBoundKeys`. Use a virtual internal CTAP 2.1 authenticator with resident credentials, user verification and automatic user presence.
- In the top-level RP and the iframe, call `navigator.credentials.create()` with the fixture registration options and transient activation. Record the browser's credential JSON and check the live extension results separately. Chrome omitted the registration `payment` member and returned no browser-bound proof in either context. The strict verifier reports unconfirmed SPC enrollment for both responses.
- Provision separate disposable payment credentials for the checkout observations. Supply the preselected credential ID and authorized terms to `PaymentRequest` with `secure-payment-confirmation` as the sole method. Set the test transaction mode with DevTools `Page.setSPCTransactionMode` and `autoAccept`. Keep the original credential JSON, the independently issued server options, and the provisioned public credential record for playback. The payment assertion in each context carried the complete transaction and no browser-bound proof.
- On the top-level page, Chrome signed the normalized network URL of a required icon. In the iframe, an optional image with corrupt PNG data produced an empty signed icon URL. Chrome omitted the icon policy flag in both cases. The original browser input is recorded alongside the server's normalized options.

The replays use Chrome-generated signed bytes. The authenticator and the payment UI were automated. The synthetic fixtures cover the separate browser-bound signature and packed attestation checks.
