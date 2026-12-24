'use strict';

import { Controller } from '@hotwired/stimulus';
import {
    base64URLStringToBuffer,
    browserSupportsWebAuthnAutofill,
    bufferToBase64URLString,
    WebAuthnAbortService,
} from '@simplewebauthn/browser';

import { dispatchSignals } from './signals.js';

const isDictionary = (value) => Object.prototype.toString.call(value) === '[object Object]';
const hasOwn = (dictionary, name) => Object.prototype.hasOwnProperty.call(dictionary, name);

/**
 * Read the bytes of `payment.browserBoundSignature.signature` from client extension results.
 *
 * With `allowBuffer`, a non-empty ArrayBuffer (the live value of getClientExtensionResults()) is copied, so the bytes
 * are read before toJSON() can transform the extension results. A string is decoded from base64url or base64, padded
 * or not, the encodings the server accepts.
 *
 * @param {unknown} results Client extension results
 * @param {boolean} allowBuffer Whether the signature may be an ArrayBuffer
 * @returns {Uint8Array|undefined} The signature bytes, or undefined when the results carry no browser-bound signature
 * @throws {TypeError} When the results or the signature are malformed
 */
function readBrowserBoundSignature(results, allowBuffer = false) {
    if (results === undefined) {
        return;
    }
    if (!isDictionary(results)) {
        throw new TypeError('Expected an object for client extension results.');
    }
    if (!hasOwn(results, 'payment')) {
        return;
    }
    const { payment } = results;
    if (!isDictionary(payment)) {
        throw new TypeError('Expected an object for the payment extension result.');
    }
    if (!hasOwn(payment, 'browserBoundSignature')) {
        return;
    }
    const proof = payment.browserBoundSignature;
    if (!isDictionary(proof) || !hasOwn(proof, 'signature')) {
        throw new TypeError('Expected a browser-bound signature.');
    }
    const { signature } = proof;
    if (allowBuffer && signature instanceof ArrayBuffer && signature.byteLength > 0) {
        return new Uint8Array(signature.slice(0));
    }
    if (
        typeof signature !== 'string' ||
        signature.trim() !== signature ||
        !/^(?:[A-Za-z0-9_-]+|[A-Za-z0-9+/]+)={0,2}$/.test(signature)
    ) {
        throw new TypeError('Invalid browser-bound signature encoding.');
    }
    const base64 = signature.replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

/**
 * Serialise a Secure Payment Confirmation registration with credential.toJSON(), keeping its browser-bound signature.
 *
 * Some browsers omit `clientExtensionResults.payment` in toJSON(), and the server rejects a registration whose client
 * data carries a browser-bound public key without that signature. Only the signature is recovered from
 * getClientExtensionResults(); a signature toJSON() already wrote is kept when it matches the live one.
 *
 * @param {PublicKeyCredential} credential
 * @returns {Object} JSON-serialised credential
 * @throws {TypeError} When the live and serialised signatures differ or are malformed
 */
function serializePaymentRegistration(credential) {
    const liveSignature = readBrowserBoundSignature(credential.getClientExtensionResults(), true);
    const json = credential.toJSON();
    const serializedSignature = readBrowserBoundSignature(json.clientExtensionResults);
    if (!liveSignature) {
        return json;
    }
    if (serializedSignature) {
        if (
            liveSignature.length !== serializedSignature.length ||
            liveSignature.some((byte, index) => byte !== serializedSignature[index])
        ) {
            throw new TypeError('Conflicting browser-bound signatures.');
        }
        return json;
    }
    const results = json.clientExtensionResults;
    return {
        ...json,
        clientExtensionResults: {
            ...results,
            payment: {
                ...results?.payment,
                browserBoundSignature: { signature: bufferToBase64URLString(liveSignature.buffer) },
            },
        },
    };
}

/**
 * @typedef {import('@simplewebauthn/browser').PublicKeyCredentialCreationOptionsJSON} PublicKeyCredentialCreationOptionsJSON
 * @typedef {import('@simplewebauthn/browser').PublicKeyCredentialRequestOptionsJSON} PublicKeyCredentialRequestOptionsJSON
 * @typedef {import('@simplewebauthn/browser').RegistrationResponseJSON} RegistrationResponseJSON
 * @typedef {import('@simplewebauthn/browser').AuthenticationResponseJSON} AuthenticationResponseJSON
 */

/**
 * @typedef {Object} FieldTargetMapping
 * @property {string} name Form data key to extract.
 * @property {string} targetName Stimulus target name (without the `Target` suffix).
 */

/**
 * @typedef {Object} PrfValuesJSON
 * @property {string} first Base64url-encoded first value.
 * @property {string} [second] Base64url-encoded second value (optional).
 */

/**
 * @typedef {Object} PrfValuesBuffer
 * @property {ArrayBuffer} first Decoded first value.
 * @property {ArrayBuffer} [second] Decoded second value (optional).
 */

/**
 * Base controller for WebAuthn operations.
 *
 * Contains shared logic for authentication and registration controllers.
 *
 * @abstract
 */
export default class BaseController extends Controller {
    static values = {
        requestHeaders: {
            type: Object,
            default: {
                'Content-Type': 'application/json',
                Accept: 'application/json',
            },
        },
    };

    /**
     * Fetch options from the server.
     *
     * @template {PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON} T
     * @param {string} url The URL to fetch options from.
     * @param {Record<string, unknown>} formData The form data to send as JSON body.
     * @param {string} eventPrefix Prefix for dispatched events.
     * @returns {Promise<T|false>} The options object or `false` on error.
     */
    async _fetchOptions(url, formData, eventPrefix) {
        this._dispatchEvent(`${eventPrefix}:options:request`, { data: formData });

        try {
            const response = await fetch(url, {
                method: 'POST',
                headers: this.requestHeadersValue,
                body: JSON.stringify(formData),
            });

            if (!response.ok) {
                this._dispatchEvent(`${eventPrefix}:options:error`, { response });
                return false;
            }

            const options = await response.json();
            this._dispatchEvent(`${eventPrefix}:options:success`, { options });

            return options;
        } catch (error) {
            this._dispatchEvent(`${eventPrefix}:options:error`, { error });
            return false;
        }
    }

    /**
     * Verify credential with the server.
     *
     * The PRF results are removed before the request is built (see `_credentialForServer()`): the
     * `verify:request` event carries the credential exactly as it is sent, without them.
     *
     * @template T
     * @param {string} url The URL to verify credential at.
     * @param {RegistrationResponseJSON | AuthenticationResponseJSON} credential The credential to verify.
     * @param {string} eventPrefix Prefix for dispatched events.
     * @returns {Promise<T|false>} The verification result or `false` on error.
     */
    async _verifyCredential(url, credential, eventPrefix) {
        const serverCredential = this._credentialForServer(credential);
        this._dispatchEvent(`${eventPrefix}:verify:request`, { credential: serverCredential });

        try {
            const response = await fetch(url, {
                method: 'POST',
                headers: this.requestHeadersValue,
                body: JSON.stringify(serverCredential),
            });

            if (!response.ok) {
                this._dispatchEvent(`${eventPrefix}:verify:error`, { response });
                return false;
            }

            const result = await response.json();
            this._dispatchEvent(`${eventPrefix}:verify:success`, { result });

            await dispatchSignals(result);

            return result;
        } catch (error) {
            this._dispatchEvent(`${eventPrefix}:verify:error`, { error });
            return false;
        }
    }

    /**
     * Get form data and validate.
     *
     * @param {FieldTargetMapping[]} [fieldTargets] Field mappings.
     * @returns {Record<string, unknown> | null} Form data, or `null` if the form is invalid.
     */
    _getFormData(fieldTargets = []) {
        if (!(this.element instanceof HTMLFormElement)) {
            return {};
        }

        try {
            this.element.reportValidity();
            if (!this.element.checkValidity()) {
                return null;
            }

            const formData = new FormData(this.element);
            const data = {};

            // Extract data from targets or form fields
            fieldTargets.forEach(({ name, targetName }) => {
                const targetHasMethod = `has${targetName.charAt(0).toUpperCase() + targetName.slice(1)}Target`;
                const targetProperty = `${targetName}Target`;

                if (this[targetHasMethod]) {
                    data[name] = this[targetProperty].value;
                } else if (formData.has(name)) {
                    data[name] = formData.get(name);
                }
            });

            return this._removeEmpty(data);
        } catch (_error) {
            return {};
        }
    }

    /**
     * Remove empty values from an object recursively.
     *
     * @param {Record<string, unknown>} obj Object to clean.
     * @returns {Record<string, unknown>} Cleaned object.
     */
    _removeEmpty(obj) {
        return Object.entries(obj)
            .filter(([, v]) => v !== null && v !== '')
            .reduce((acc, [k, v]) => ({ ...acc, [k]: v === Object(v) ? this._removeEmpty(v) : v }), {});
    }

    /**
     * Process extensions input (e.g., PRF) before passing options to the authenticator.
     *
     * @template {PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON} T
     * @param {T} options WebAuthn options.
     * @returns {T} Processed options.
     */
    _processExtensionsInput(options) {
        if (!options?.extensions) {
            return options;
        }

        if (options.extensions.prf) {
            options.extensions.prf = this._processPrfInput(options.extensions.prf);
        }

        // CTAP 2.1 §12.2: credBlob ships as base64url over JSON, but the
        // browser expects a BufferSource. The string form is what
        // CredentialBlobInputExtension produces server-side.
        if (typeof options.extensions.credBlob === 'string') {
            options.extensions.credBlob = base64URLStringToBuffer(options.extensions.credBlob);
        }

        return options;
    }

    /**
     * Process PRF input by decoding base64url strings into ArrayBuffers.
     *
     * @param {Record<string, any>} prf PRF extension object.
     * @returns {Record<string, any>} Processed PRF object.
     */
    _processPrfInput(prf) {
        if (prf.eval) {
            prf.eval = this._importPrfValues(prf.eval);
        }

        if (prf.evalByCredential) {
            Object.keys(prf.evalByCredential).forEach((key) => {
                prf.evalByCredential[key] = this._importPrfValues(prf.evalByCredential[key]);
            });
        }

        return prf;
    }

    /**
     * Import PRF values from base64url strings to ArrayBuffer.
     *
     * Idempotent: values that are already ArrayBuffers are passed through.
     *
     * @param {PrfValuesJSON} values PRF values with base64url strings.
     * @returns {PrfValuesBuffer} PRF values with ArrayBuffers.
     */
    _importPrfValues(values) {
        const result = { ...values };
        if (typeof values.first === 'string') {
            result.first = base64URLStringToBuffer(values.first);
        }
        if (typeof values.second === 'string') {
            result.second = base64URLStringToBuffer(values.second);
        }
        return result;
    }

    /**
     * Process extensions output (e.g., PRF) after the authenticator answers.
     *
     * The PRF results are encoded as base64url strings for the listeners of the `credential` event.
     * They never reach the server: see `_credentialForServer()`.
     *
     * The Secure Payment Confirmation browser-bound signature, returned at registration and at
     * authentication, is encoded as a base64url string too: the server verifies it.
     *
     * @template {RegistrationResponseJSON | AuthenticationResponseJSON} T
     * @param {T} credential WebAuthn credential.
     * @returns {T} Processed credential.
     */
    _processExtensionsOutput(credential) {
        if (!credential?.clientExtensionResults) {
            return credential;
        }

        if (credential.clientExtensionResults.prf) {
            credential.clientExtensionResults.prf = this._processPrfOutput(credential.clientExtensionResults.prf);
        }

        // CTAP 2.1 §12.2: getCredBlob assertion output is an ArrayBuffer of
        // raw bytes — encode to base64url so the JSON we POST back to the
        // server is round-trippable through CredentialBlobAssertionOutput.
        if (credential.clientExtensionResults.credBlob instanceof ArrayBuffer) {
            credential.clientExtensionResults.credBlob = bufferToBase64URLString(
                credential.clientExtensionResults.credBlob
            );
        }

        const browserBoundSignature = credential.clientExtensionResults.payment?.browserBoundSignature;
        if (browserBoundSignature?.signature instanceof ArrayBuffer) {
            browserBoundSignature.signature = bufferToBase64URLString(browserBoundSignature.signature);
        }

        return credential;
    }

    /**
     * Process PRF output by encoding ArrayBuffers to base64url strings.
     *
     * @param {Record<string, any>} prf PRF extension result.
     * @returns {Record<string, any>} Processed PRF result.
     */
    _processPrfOutput(prf) {
        if (!prf.results) {
            return prf;
        }

        prf.results = this._exportPrfValues(prf.results);
        return prf;
    }

    /**
     * Export PRF values from ArrayBuffer to base64url strings.
     *
     * Idempotent: values that are already strings (typically because the
     * native L3 `toJSON()` already encoded them) are passed through unchanged.
     *
     * @param {PrfValuesBuffer} values PRF values with ArrayBuffers.
     * @returns {PrfValuesJSON} PRF values with base64url strings.
     */
    _exportPrfValues(values) {
        const result = { ...values };
        if (values.first instanceof ArrayBuffer) {
            result.first = bufferToBase64URLString(values.first);
        }
        if (values.second instanceof ArrayBuffer) {
            result.second = bufferToBase64URLString(values.second);
        }
        return result;
    }

    /**
     * Credential to send to the server: the given one without its PRF results.
     *
     * The PRF results are secrets derived by the authenticator, typically used to derive a client-side
     * encryption key that the server must never know. The server does not need them to verify the ceremony,
     * so they are only exposed to the application through the `credential` event, and are removed from the
     * request body and from the `result` field. Non-secret PRF outputs, such as `enabled`, are kept.
     *
     * The given credential is not modified, so listeners that keep a reference to it still read the results.
     *
     * @template {RegistrationResponseJSON | AuthenticationResponseJSON} T
     * @param {T} credential WebAuthn credential.
     * @returns {T} The credential itself when it carries no PRF results, otherwise a copy without them.
     */
    _credentialForServer(credential) {
        const prf = credential?.clientExtensionResults?.prf;
        if (prf?.results === undefined) {
            return credential;
        }

        const serverPrf = { ...prf };
        delete serverPrf.results;

        return {
            ...credential,
            clientExtensionResults: {
                ...credential.clientExtensionResults,
                prf: serverPrf,
            },
        };
    }

    /**
     * Dispatch a bubbling custom event from the controller element.
     *
     * @param {string} name Event name.
     * @param {Record<string, unknown>} payload Event detail payload.
     */
    _dispatchEvent(name, payload) {
        this.element.dispatchEvent(new CustomEvent(name, { detail: payload, bubbles: true }));
    }

    /**
     * Navigate to the given URI on a successful ceremony when
     * `successRedirectUri` is configured. Extracted from the consumers so
     * tests can spy on this method without having to redefine `window.location`
     * (which jsdom marks as non-configurable).
     *
     * @param {string} uri
     */
    _redirect(uri) {
        window.location.replace(uri);
    }

    /**
     * Read the WebAuthn L3 §5.1.7 client capability map for the current
     * user agent. Memoised per controller instance.
     *
     * On user agents that do not implement
     * `PublicKeyCredential.getClientCapabilities()` (everything pre-L3) this
     * returns a synthetic plain object built from the legacy feature
     * detectors we still depend on:
     *
     *  - `conditionalGet` ← `browserSupportsWebAuthnAutofill()` (which
     *    itself wraps the deprecated `isConditionalMediationAvailable()`).
     *
     * Other capabilities are reported as `false` on the fallback path —
     * callers that depend on them should treat absence as "unsupported"
     * rather than "unknown" and either skip the optional behaviour or
     * surface it to the user.
     *
     * @returns {Promise<Object<string, boolean>>}
     */
    async _getClientCapabilities() {
        if (this._clientCapabilitiesCache !== undefined) {
            return this._clientCapabilitiesCache;
        }

        if (
            typeof PublicKeyCredential !== 'undefined' &&
            typeof PublicKeyCredential.getClientCapabilities === 'function'
        ) {
            const native = await PublicKeyCredential.getClientCapabilities();
            // The spec returns a MapLike. Normalise to a plain object so
            // callers can treat it like any other JSON payload.
            this._clientCapabilitiesCache =
                native instanceof Map ? Object.fromEntries(native.entries()) : { ...native };
            return this._clientCapabilitiesCache;
        }

        const supportsAutofill = await browserSupportsWebAuthnAutofill();
        this._clientCapabilitiesCache = {
            conditionalGet: supportsAutofill,
        };
        return this._clientCapabilitiesCache;
    }

    /**
     * Whether the user agent ships the WebAuthn L3 §5.1.13–14 JSON helpers
     * (`PublicKeyCredential.parseCreationOptionsFromJSON`,
     * `parseRequestOptionsFromJSON`, `credential.toJSON()`). When true the
     * controllers call `navigator.credentials.{create,get}()` directly —
     * the native parser converts every standard field, including known
     * extensions, so the manual `_processExtensionsInput`/`Output` passes
     * are unnecessary on this code path.
     *
     * Caveat: a controller method that depends on `toJSON()` should also
     * check that the returned credential exposes it, since some user agents
     * may ship the parser without the serializer or vice-versa.
     *
     * @returns {boolean}
     */
    _supportsNativeJsonHelpers() {
        return (
            typeof PublicKeyCredential !== 'undefined' &&
            typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
            typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
        );
    }

    /**
     * Run a registration ceremony via the native WebAuthn L3 helpers.
     * Caller must have checked {@see _supportsNativeJsonHelpers} first.
     *
     * @param {Object} optionsJSON - WebAuthn credential creation options (canonical JSON shape)
     * @param {Object} extras - Extra options forwarded to navigator.credentials.create()
     * @returns {Promise<Object>} JSON-serialised credential (via credential.toJSON())
     */
    async _nativeCreate(optionsJSON, extras = {}) {
        const isPayment = optionsJSON.extensions?.payment?.isPayment === true;
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(optionsJSON);
        const credential = await navigator.credentials.create({
            publicKey,
            signal: WebAuthnAbortService.createNewAbortSignal(),
            ...extras,
        });
        if (credential === null) {
            throw new Error('navigator.credentials.create() returned null');
        }
        return isPayment ? serializePaymentRegistration(credential) : credential.toJSON();
    }

    /**
     * Run an assertion ceremony via the native WebAuthn L3 helpers.
     * Caller must have checked {@see _supportsNativeJsonHelpers} first.
     *
     * @param {Object} optionsJSON - WebAuthn credential request options (canonical JSON shape)
     * @param {Object} extras - Extra options forwarded to navigator.credentials.get()
     * @returns {Promise<Object>} JSON-serialised credential (via credential.toJSON())
     */
    async _nativeGet(optionsJSON, extras = {}) {
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(optionsJSON);
        const credential = await navigator.credentials.get({
            publicKey,
            signal: WebAuthnAbortService.createNewAbortSignal(),
            ...extras,
        });
        if (credential === null) {
            throw new Error('navigator.credentials.get() returned null');
        }
        return credential.toJSON();
    }
}
