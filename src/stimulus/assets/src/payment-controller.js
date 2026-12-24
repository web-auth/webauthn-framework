'use strict';

import { base64URLStringToBuffer } from '@simplewebauthn/browser';
import AuthenticationController from './authentication-controller.js';

/**
 * @typedef {import('@simplewebauthn/browser').PublicKeyCredentialRequestOptionsJSON} PublicKeyCredentialRequestOptionsJSON
 * @typedef {import('@simplewebauthn/browser').AuthenticationResponseJSON} AuthenticationResponseJSON
 */

/**
 * Payment method identifier of the Secure Payment Confirmation payment handler (SPC §4.1).
 */
const SECURE_PAYMENT_CONFIRMATION = 'secure-payment-confirmation';

/**
 * Stimulus controller for W3C Secure Payment Confirmation (SPC).
 *
 * An SPC authentication goes through the Payment Request API, never through `navigator.credentials.get()`: the
 * specification refuses the `payment` extension with a "NotAllowedError" outside the "secure-payment-confirmation"
 * payment handler (SPC §5, client extension processing for authentication), and Chromium does the same.
 *
 * The controller fetches the request options like the authentication controller. The server puts the transaction in
 * `extensions.payment` (`PaymentExtension::authenticate()`): the controller turns the options into a
 * `SecurePaymentConfirmationRequest` (SPC §4.4), shows a `PaymentRequest` whose only method is
 * "secure-payment-confirmation", and sends the `PublicKeyCredential` found in `PaymentResponse.details` (SPC §4.11)
 * to the result URL in the JSON shape of an authentication. Its client data has the type "payment.get" and carries
 * the transaction the user confirmed.
 *
 * The browser-bound signature of `clientExtensionResults.payment` is an ArrayBuffer that `toJSON()` may leave out:
 * it is read from `getClientExtensionResults()` and encoded to base64url, and the server verifies it against the
 * browser-bound public key of `clientDataJSON.payment`.
 *
 * A browser without SPC dispatches `webauthn:unsupported` with the reason given by
 * `PaymentRequest.securePaymentConfirmationAvailability()` (SPC §4.6). The other events are those of the
 * authentication controller.
 *
 * Usage:
 * <form data-controller="webauthn--payment"
 *       data-webauthn--payment-options-url-value="/payment/options"
 *       data-webauthn--payment-result-url-value="/payment/verify"
 *       data-action="submit->webauthn--payment#authenticate">
 *   <input type="hidden" data-webauthn--payment-target="result">
 *   <button type="submit">Confirm payment</button>
 * </form>
 */
export default class PaymentController extends AuthenticationController {
    static values = {
        ...AuthenticationController.values,
        optionsUrl: { type: String, default: '/payment/options' },
        resultUrl: { type: String, default: '/payment/verify' },
    };

    /**
     * Abort the payment request still on screen when the controller is disconnected.
     */
    disconnect() {
        super.disconnect();
        this._abortPaymentRequest();
    }

    /**
     * Confirm the payment with SPC.
     *
     * @param {Event} event Form submit event.
     * @returns {Promise<void>}
     */
    async authenticate(event) {
        event.preventDefault();

        const availability = await this._securePaymentConfirmationAvailability();
        if (availability !== 'available') {
            this._dispatchEvent('webauthn:unsupported', { reason: availability });
            return;
        }

        await this._startAuthentication();
    }

    /**
     * SPC has no conditional mediation: the `conditionalUi` value is ignored.
     *
     * @private
     * @returns {Promise<void>}
     */
    async _startAuthenticationWithConditionalUi() {}

    /**
     * Show the SPC transaction dialog and return the credential of the payment handler as JSON.
     *
     * The payment request is completed as soon as the credential is read, with the default "unknown" result: the user
     * agent shows no outcome, the verification by the server is reported by the events of the controller.
     *
     * @protected
     * @param {PublicKeyCredentialRequestOptionsJSON} credentialRequestOptions WebAuthn credential request options.
     * @returns {Promise<AuthenticationResponseJSON>} JSON-serialised credential.
     */
    async _requestCredential(credentialRequestOptions) {
        const request = new PaymentRequest(
            [
                {
                    supportedMethods: SECURE_PAYMENT_CONFIRMATION,
                    data: this._securePaymentConfirmationRequest(credentialRequestOptions),
                },
            ],
            { total: { label: 'Total', amount: credentialRequestOptions.extensions.payment.total } }
        );

        this._paymentRequest = request;
        let response;
        try {
            response = await request.show();
        } finally {
            this._paymentRequest = null;
        }

        try {
            return this._credentialToJSON(response.details);
        } finally {
            await response.complete();
        }
    }

    /**
     * Map the request options to a `SecurePaymentConfirmationRequest` (SPC §4.4).
     *
     * The transaction comes from the `payment` extension input, the challenge, the timeout and the credential IDs from
     * the options. SPC needs the credential IDs: options without `allowCredentials` cannot be used. An empty
     * `payeeName` or `payeeOrigin` is left out, since the payment handler refuses an empty one (SPC §4.8). The other
     * extensions are forwarded; the payment handler adds the `payment` extension itself (SPC §4.11). The user
     * verification is always required by the payment handler.
     *
     * @param {PublicKeyCredentialRequestOptionsJSON} options WebAuthn credential request options.
     * @returns {Object} SecurePaymentConfirmationRequest.
     */
    _securePaymentConfirmationRequest(options) {
        const { payment, ...extensions } = options.extensions ?? {};
        if (payment === null || typeof payment !== 'object') {
            throw new TypeError('The request options have no "payment" extension.');
        }
        const credentialIds = (options.allowCredentials ?? []).map(({ id }) => base64URLStringToBuffer(id));
        if (credentialIds.length === 0) {
            throw new TypeError('Secure Payment Confirmation needs the credential IDs in "allowCredentials".');
        }

        return {
            challenge: base64URLStringToBuffer(options.challenge),
            rpId: payment.rpId ?? options.rpId,
            credentialIds,
            instrument: payment.instrument,
            ...(typeof options.timeout === 'number' ? { timeout: options.timeout } : {}),
            ...(payment.payeeName ? { payeeName: payment.payeeName } : {}),
            ...(payment.payeeOrigin ? { payeeOrigin: payment.payeeOrigin } : {}),
            ...(payment.paymentEntitiesLogos?.length > 0 ? { paymentEntitiesLogos: payment.paymentEntitiesLogos } : {}),
            ...(Array.isArray(payment.browserBoundPubKeyCredParams)
                ? { browserBoundPubKeyCredParams: payment.browserBoundPubKeyCredParams }
                : {}),
            ...(Object.keys(extensions).length > 0
                ? { extensions: this._processExtensionsInput({ extensions }).extensions }
                : {}),
        };
    }

    /**
     * JSON form of the credential returned in `PaymentResponse.details`.
     *
     * `toJSON()` drops the `payment` client extension result in Chromium, so it is taken from
     * `getClientExtensionResults()` when the JSON lacks it. Its signature is still an ArrayBuffer here:
     * `_processExtensionsOutput()` encodes it.
     *
     * @param {PublicKeyCredential} credential Credential of the payment handler.
     * @returns {AuthenticationResponseJSON} JSON-serialised credential.
     */
    _credentialToJSON(credential) {
        const json = credential.toJSON();
        const payment = credential.getClientExtensionResults().payment;
        if (payment === undefined || json.clientExtensionResults?.payment !== undefined) {
            return json;
        }

        return { ...json, clientExtensionResults: { ...json.clientExtensionResults, payment } };
    }

    /**
     * Availability of SPC in this frame (SPC §4.6): "available", or the reason why it is not.
     *
     * @returns {Promise<string>}
     */
    async _securePaymentConfirmationAvailability() {
        if (
            typeof PaymentRequest !== 'function' ||
            typeof PaymentRequest.securePaymentConfirmationAvailability !== 'function'
        ) {
            return 'unavailable-feature-not-enabled';
        }

        return PaymentRequest.securePaymentConfirmationAvailability();
    }

    /**
     * Abort the payment request on screen, if any. Its `show()` promise then rejects with an "AbortError".
     */
    _abortPaymentRequest() {
        const request = this._paymentRequest;
        this._paymentRequest = null;
        request?.abort().catch(() => {});
    }
}
