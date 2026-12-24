# Payment Controller: Secure Payment Confirmation

Stimulus controller for [W3C Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/).
It extends `AuthenticationController` (its values, targets and events apply) but obtains the assertion through
the Payment Request API:

1. An SPC authentication cannot go through `navigator.credentials.get()`: the specification refuses the
   `payment` extension with a `NotAllowedError` outside the `secure-payment-confirmation` payment handler
   (SPC §5, client extension processing for authentication). The controller turns the server-supplied
   request options into a `SecurePaymentConfirmationRequest` (SPC §4.4) and shows a `PaymentRequest` whose
   only method is `secure-payment-confirmation`. The browser displays its own transaction dialog.
2. The `PublicKeyCredential` returned in `PaymentResponse.details` (SPC §4.11) is sent to your verifier in
   the JSON shape of an authentication. Its `clientDataJSON` has the type `payment.get` and carries the
   transaction the user confirmed. The browser-bound signature of `clientExtensionResults.payment` is read
   from `getClientExtensionResults()`, since `toJSON()` may leave it out, and encoded to base64url. The
   server checks it against `clientDataJSON.payment.browserBoundPublicKey`.

Registering an SPC credential needs no dedicated controller: use the registration controller with
creation options carrying `PaymentExtension::register()` (SPC §3).

## Security model

Per W3C SPC §5.1, what the user actually signs is `clientDataJSON.payment`, the values returned to the
relying party in the assertion's client data. Those values come from the **server-issued** request options
(`PublicKeyCredentialRequestOptions.extensions.payment`). Never let the browser supply payment data: any
client-controlled field can be tampered with. Build your transaction server-side, store its details indexed
by an opaque ID, and only pass that ID through HTML.

## Installation

```bash
npm install @web-auth/webauthn-stimulus
```

## Usage

```html
<form data-controller="webauthn--payment"
      data-action="submit->webauthn--payment#authenticate"
      data-webauthn--payment-options-url-value="/payment/<?= htmlspecialchars($transaction->getId()) ?>/options"
      data-webauthn--payment-result-url-value="/payment/<?= htmlspecialchars($transaction->getId()) ?>/verify">

    <!-- Display payment info from server-side data -->
    <p>Amount: <?= htmlspecialchars($transaction->getFormattedAmount()) ?></p>

    <input type="hidden" data-webauthn--payment-target="result">
    <button type="submit">Confirm payment</button>
</form>
```

The `webauthn--payment-options-url-value` endpoint must return a JSON
`PublicKeyCredentialRequestOptions` whose `extensions.payment` field is the
serialised `PaymentExtension::authenticate(...)` produced server-side.

The controller has no value for the transaction: it only posts the
`username` and `userVerification` fields of the form to the options URL.
The transaction ID is therefore part of the URL, and the server looks the
transaction up from it.

### What the request options must contain

| Request options                                    | `SecurePaymentConfirmationRequest`                  |
|----------------------------------------------------|-----------------------------------------------------|
| `challenge`                                        | `challenge`                                         |
| `extensions.payment.rpId` (or `rpId`)              | `rpId`                                              |
| `allowCredentials[].id`, at least one              | `credentialIds`                                     |
| `extensions.payment.instrument`                    | `instrument`                                        |
| `extensions.payment.payeeName` / `payeeOrigin`     | `payeeName` / `payeeOrigin`, left out when empty    |
| `extensions.payment.paymentEntitiesLogos`          | `paymentEntitiesLogos`, left out when empty         |
| `extensions.payment.browserBoundPubKeyCredParams`  | `browserBoundPubKeyCredParams`                      |
| `timeout`                                          | `timeout`                                           |
| the other `extensions`                             | `extensions`                                        |
| `extensions.payment.total`                         | the `total` of the payment details                  |

SPC identifies the credentials by ID: options without `allowCredentials` make the controller dispatch an
error. The payment handler requires a `payeeName` or a `payeeOrigin` (SPC §4.8) and always requires user
verification (SPC §4.11), whatever `userVerification` says. The browser signs the values it displayed:
the currency in upper case (the Payment Request API canonicalises it), the origins and the icon URL as it
serialises them. Issue them in that form, as the server compares them with the options.

## Configuration

`PaymentController` inherits [`AuthenticationController`](./assets/src/authentication-controller.js)'s
values, targets and actions. Defaults for the URL values change to match the SPC convention:

| Value         | Default            |
|---------------|--------------------|
| `optionsUrl`  | `/payment/options` |
| `resultUrl`   | `/payment/verify`  |

`submitViaForm` and `successRedirectUri` behave as for the authentication controller. SPC has no
conditional mediation: `conditionalUi` and `verifyAutofillInput` are ignored, and so is a `uiMode` in the
options.

## Events

The controller dispatches the same events as `AuthenticationController`,
prefixed with `webauthn:authentication:` (not `webauthn:payment:`). Filter
on the originating controller in the listener:

```javascript
form.addEventListener('webauthn:authentication:credential', (event) => {
    // event.detail.credential.clientExtensionResults.payment.browserBoundSignature.signature
    // is already a base64url string, ready to be sent to the verifier.
});
```

A browser without SPC dispatches `webauthn:unsupported` with a `reason`, the result of
`PaymentRequest.securePaymentConfirmationAvailability()` (SPC §4.6), or `unavailable-feature-not-enabled`
when the browser lacks that method or the Payment Request API. Fall back to another flow there.

A refused or cancelled transaction dialog dispatches `webauthn:authentication:error` with the
`DOMException` of `PaymentRequest.show()`: `NotAllowedError` when the user chose to authenticate another
way or no credential matched, `AbortError` when the user cancelled, `OptOutError` when the user opted out.

The payment request is completed as soon as the credential is read, without a result: the browser shows
no outcome, and the verification by the server is reported by the `verify:*` events.

## Server side

The Symfony bundle wires the SPC validation pieces automatically:

- `PaymentClientDataCollector` is registered as a `ClientDataCollector` for
  the `payment.get` `clientDataJSON` type. It compares the signed
  `clientDataJSON.payment` field-by-field with the request options'
  `payment` extension input, closing the SPC threat that a compromised
  client substitutes the amount the user actually signs.
- `CheckBrowserBoundSignature`, part of every ceremony, verifies the
  browser-bound signature over the raw `clientDataJSON` with the
  browser-bound public key of the client data, at registration and at
  authentication. A user agent may return neither (no browser-bound key):
  the ceremony then relies on the passkey alone. Only one of them, or a
  signature that does not verify, fails the ceremony. Send
  `clientExtensionResults` with the credential: the signature lives there.
- `PaymentExtensionOutputChecker` is added to the
  `ExtensionOutputCheckerHandler`. It rejects a `payment` entry in the
  authenticator data, where a conforming authenticator never puts one.

A standard `AuthenticatorAssertionResponseValidator->check(...)` call
therefore performs full SPC validation:

```php
$credentialRecord = $this->authenticatorAssertionResponseValidator->check(
    credentialRecord: $storedCredentialRecord,
    authenticatorAssertionResponse: $credential->response,
    publicKeyCredentialRequestOptions: $storedOptions,
    host: 'example.com',
    userHandle: $userId,
);
```

For full server documentation including the request-side
`PaymentExtension::authenticate(...)` builder and the data-structure
catalogue, see [Secure payment confirmation](https://docs.spomky-labs.com/webauthn/latest/pure-php/advanced-behaviours/secure-payment-confirmation/)
in the documentation.
