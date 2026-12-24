'use strict';

import { Application } from '@hotwired/stimulus';
import { getByTestId, waitFor } from '@testing-library/dom';
import { clearDOM, mountDOM } from '@symfony/stimulus-testing';
import * as SimpleWebAuthnBrowser from '@simplewebauthn/browser';
import PaymentController from '../src/payment-controller';

jest.mock('@simplewebauthn/browser');

const startStimulus = () => {
    const application = Application.start();
    application.register('webauthn--payment', PaymentController);
    return application;
};

const submitForm = (form) => {
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
};

const bytes = (buffer) => Array.from(new Uint8Array(buffer));

const paymentOptions = (overrides = {}) => ({
    challenge: 'AQID',
    rpId: 'bank.example',
    timeout: 60000,
    userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: 'BAUG' }],
    extensions: {
        payment: {
            isPayment: true,
            rpId: 'bank.example',
            topOrigin: 'https://merchant.example',
            total: { currency: 'EUR', value: '12.34' },
            instrument: {
                displayName: 'Card 1234',
                icon: 'https://bank.example/card.png',
                iconMustBeShown: true,
            },
            payeeName: 'Merchant',
            payeeOrigin: 'https://merchant.example',
            paymentEntitiesLogos: [{ url: 'https://network.example/logo.png', label: 'Network' }],
            browserBoundPubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        },
    },
    ...overrides,
});

const credentialJson = (clientExtensionResults = {}) => ({
    id: 'BAUG',
    rawId: 'BAUG',
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: { clientDataJSON: 'cdj', authenticatorData: 'ad', signature: 'sig', userHandle: 'uh' },
    clientExtensionResults,
});

const signatureBytes = () => new Uint8Array([0x68, 0x65, 0x6c, 0x6c, 0x6f]).buffer;

const paymentHandlerCredential = ({ json = credentialJson(), liveResults = {} } = {}) => ({
    toJSON: () => json,
    getClientExtensionResults: () => liveResults,
});

describe('PaymentController', () => {
    let container;
    let fetchMock;
    let application;
    let paymentRequests;
    let originalPaymentRequest;

    const installPaymentRequest = ({ availability = 'available', show } = {}) => {
        class FakePaymentRequest {
            static securePaymentConfirmationAvailability = jest.fn().mockResolvedValue(availability);

            constructor(methodData, details) {
                this.methodData = methodData;
                this.details = details;
                this.show = show ?? jest.fn();
                this.abort = jest.fn().mockResolvedValue(undefined);
                paymentRequests.push(this);
            }
        }
        globalThis.PaymentRequest = FakePaymentRequest;
    };

    const paymentResponse = (credential) => ({
        details: credential,
        complete: jest.fn().mockResolvedValue(undefined),
    });

    const listen = (form, name) => {
        const events = [];
        form.addEventListener(name, (event) => events.push(event.detail));
        return events;
    };

    const connect = async (form) => {
        const connected = listen(form, 'webauthn:authentication:connect');
        application = startStimulus();
        await waitFor(() => expect(connected).toHaveLength(1));
    };

    const mount = (attributes = '') => {
        container = mountDOM(`
            <form
                data-testid="payment-form"
                data-controller="webauthn--payment"
                data-action="submit->webauthn--payment#authenticate"
                data-webauthn--payment-options-url-value="/payment/options"
                data-webauthn--payment-result-url-value="/payment/verify"
                ${attributes}
            >
                <input type="hidden" data-webauthn--payment-target="result">
                <button type="submit">Pay</button>
            </form>
        `);
        return getByTestId(container, 'payment-form');
    };

    beforeEach(() => {
        paymentRequests = [];
        originalPaymentRequest = globalThis.PaymentRequest;
        fetchMock = jest.fn();
        globalThis.fetch = fetchMock;

        SimpleWebAuthnBrowser.browserSupportsWebAuthn.mockReturnValue(true);
        SimpleWebAuthnBrowser.browserSupportsWebAuthnAutofill.mockResolvedValue(false);
        SimpleWebAuthnBrowser.platformAuthenticatorIsAvailable.mockResolvedValue(true);
        SimpleWebAuthnBrowser.base64URLStringToBuffer.mockImplementation((value) => {
            const decoded = Buffer.from(value, 'base64url');
            return decoded.buffer.slice(decoded.byteOffset, decoded.byteOffset + decoded.byteLength);
        });
        SimpleWebAuthnBrowser.bufferToBase64URLString.mockImplementation((buffer) =>
            Buffer.from(new Uint8Array(buffer)).toString('base64url')
        );
    });

    afterEach(() => {
        if (application) {
            application.stop();
            application = null;
        }
        clearDOM();
        jest.clearAllMocks();
        delete globalThis.fetch;
        if (originalPaymentRequest === undefined) {
            delete globalThis.PaymentRequest;
        } else {
            globalThis.PaymentRequest = originalPaymentRequest;
        }
    });

    it('shows a secure-payment-confirmation payment request built from the request options', async () => {
        const form = mount();
        const show = jest.fn().mockResolvedValue(paymentResponse(paymentHandlerCredential()));
        installPaymentRequest({ show });
        fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() })
            .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
        expect(paymentRequests).toHaveLength(1);
        const [request] = paymentRequests;
        expect(show).toHaveBeenCalledTimes(1);
        expect(request.methodData).toHaveLength(1);
        expect(request.methodData[0].supportedMethods).toBe('secure-payment-confirmation');
        const { data } = request.methodData[0];
        expect(bytes(data.challenge)).toEqual([1, 2, 3]);
        expect(data.credentialIds.map(bytes)).toEqual([[4, 5, 6]]);
        expect(data).toEqual({
            challenge: expect.anything(),
            rpId: 'bank.example',
            credentialIds: [expect.anything()],
            instrument: {
                displayName: 'Card 1234',
                icon: 'https://bank.example/card.png',
                iconMustBeShown: true,
            },
            timeout: 60000,
            payeeName: 'Merchant',
            payeeOrigin: 'https://merchant.example',
            paymentEntitiesLogos: [{ url: 'https://network.example/logo.png', label: 'Network' }],
            browserBoundPubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        });
        expect(request.details).toEqual({ total: { label: 'Total', amount: { currency: 'EUR', value: '12.34' } } });
        expect(SimpleWebAuthnBrowser.startAuthentication).not.toHaveBeenCalled();
    });

    it('leaves out an empty payee and forwards the other extensions without the payment one', async () => {
        const form = mount();
        const options = paymentOptions();
        options.extensions.payment.payeeOrigin = '';
        options.extensions.payment.paymentEntitiesLogos = [];
        options.extensions.getCredBlob = true;
        const show = jest.fn().mockResolvedValue(paymentResponse(paymentHandlerCredential()));
        installPaymentRequest({ show });
        fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => options })
            .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
        const { data } = paymentRequests[0].methodData[0];
        expect(data.payeeName).toBe('Merchant');
        expect(data).not.toHaveProperty('payeeOrigin');
        expect(data).not.toHaveProperty('paymentEntitiesLogos');
        expect(data.extensions).toEqual({ getCredBlob: true });
    });

    it('posts the credential of the payment handler with the browser-bound signature toJSON() leaves out', async () => {
        const form = mount();
        const response = paymentResponse(
            paymentHandlerCredential({
                json: credentialJson({}),
                liveResults: { payment: { browserBoundSignature: { signature: signatureBytes() } } },
            })
        );
        installPaymentRequest({ show: jest.fn().mockResolvedValue(response) });
        fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() })
            .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });
        const verified = listen(form, 'webauthn:authentication:verify:success');

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(verified).toHaveLength(1));
        expect(fetchMock.mock.calls[1][0]).toBe('/payment/verify');
        const posted = JSON.parse(fetchMock.mock.calls[1][1].body);
        expect(posted).toEqual(credentialJson({ payment: { browserBoundSignature: { signature: 'aGVsbG8' } } }));
        expect(response.complete).toHaveBeenCalledTimes(1);
        expect(response.complete).toHaveBeenCalledWith();
    });

    it('keeps the payment result toJSON() already serialised', async () => {
        const form = mount();
        const serialised = { payment: { browserBoundSignature: { signature: 'c2VyaWFsaXNlZA' } } };
        const response = paymentResponse(
            paymentHandlerCredential({
                json: credentialJson(serialised),
                liveResults: { payment: { browserBoundSignature: { signature: signatureBytes() } } },
            })
        );
        installPaymentRequest({ show: jest.fn().mockResolvedValue(response) });
        fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() })
            .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
        expect(JSON.parse(fetchMock.mock.calls[1][1].body).clientExtensionResults).toEqual(serialised);
    });

    it('posts a credential without browser-bound key unchanged', async () => {
        const form = mount();
        installPaymentRequest({ show: jest.fn().mockResolvedValue(paymentResponse(paymentHandlerCredential())) });
        fetchMock
            .mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() })
            .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
        expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual(credentialJson({}));
    });

    it('reports a browser without the payment request API as unsupported', async () => {
        const form = mount();
        delete globalThis.PaymentRequest;
        const unsupported = listen(form, 'webauthn:unsupported');

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(unsupported).toHaveLength(1));
        expect(unsupported[0]).toEqual({ reason: 'unavailable-feature-not-enabled' });
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('reports the reason why secure payment confirmation is unavailable', async () => {
        const form = mount();
        installPaymentRequest({ availability: 'unavailable-no-user-verifying-platform-authenticator' });
        const unsupported = listen(form, 'webauthn:unsupported');

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(unsupported).toHaveLength(1));
        expect(unsupported[0]).toEqual({ reason: 'unavailable-no-user-verifying-platform-authenticator' });
        expect(fetchMock).not.toHaveBeenCalled();
        expect(paymentRequests).toHaveLength(0);
    });

    it('dispatches the error of a refused payment request and verifies nothing', async () => {
        const form = mount();
        const refusal = new DOMException('The user refused.', 'NotAllowedError');
        installPaymentRequest({ show: jest.fn().mockRejectedValue(refusal) });
        fetchMock.mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() });
        const errors = listen(form, 'webauthn:authentication:error');

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(errors).toHaveLength(1));
        expect(errors[0].error).toBe(refusal);
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it.each([
        ['without credential IDs', { allowCredentials: [] }, 'credential IDs'],
        ['without payment extension', { extensions: {} }, '"payment" extension'],
    ])('refuses request options %s before showing anything', async (_case, overrides, message) => {
        const form = mount();
        installPaymentRequest();
        fetchMock.mockResolvedValueOnce({ ok: true, json: async () => paymentOptions(overrides) });
        const errors = listen(form, 'webauthn:authentication:error');

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(errors).toHaveLength(1));
        expect(errors[0].error).toBeInstanceOf(TypeError);
        expect(errors[0].error.message).toContain(message);
        expect(paymentRequests).toHaveLength(0);
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('ignores the conditional UI value', async () => {
        SimpleWebAuthnBrowser.browserSupportsWebAuthnAutofill.mockResolvedValue(true);
        const form = mount('data-webauthn--payment-conditional-ui-value="true"');
        installPaymentRequest();
        const connected = listen(form, 'webauthn:authentication:connect');

        application = startStimulus();

        await waitFor(() => expect(connected).toHaveLength(1));
        await new Promise((resolve) => setTimeout(resolve, 0));
        expect(fetchMock).not.toHaveBeenCalled();
        expect(paymentRequests).toHaveLength(0);
    });

    it('aborts the payment request on screen when the controller is disconnected', async () => {
        const form = mount();
        installPaymentRequest({ show: jest.fn(() => new Promise(() => {})) });
        fetchMock.mockResolvedValueOnce({ ok: true, json: async () => paymentOptions() });

        await connect(form);
        submitForm(form);

        await waitFor(() => expect(paymentRequests).toHaveLength(1));
        await waitFor(() => expect(paymentRequests[0].show).toHaveBeenCalledTimes(1));
        form.remove();

        await waitFor(() => expect(paymentRequests[0].abort).toHaveBeenCalledTimes(1));
    });
});
