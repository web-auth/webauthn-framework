'use strict';

import { Application } from '@hotwired/stimulus';
import { getByTestId, waitFor } from '@testing-library/dom';
import { clearDOM, mountDOM } from '@symfony/stimulus-testing';
import * as SimpleWebAuthnBrowser from '@simplewebauthn/browser';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import RegistrationController from '../src/registration-controller';

// Mock @simplewebauthn/browser but keep base64 helpers + WebAuthnError real so PRF
// processing in BaseController and `instanceof WebAuthnError` checks behave normally.
jest.mock('@simplewebauthn/browser', () => {
    const actual = jest.requireActual('@simplewebauthn/browser');
    return {
        ...actual,
        browserSupportsWebAuthn: jest.fn(),
        platformAuthenticatorIsAvailable: jest.fn(),
        startRegistration: jest.fn(),
        WebAuthnAbortService: {
            cancelCeremony: jest.fn(),
            createNewAbortSignal: jest.fn(() => new AbortController().signal),
        },
    };
});

const startStimulus = () => {
    const application = Application.start();
    application.register('webauthn--registration', RegistrationController);
    return application;
};

const submitForm = (form) => {
    const submitEvent = new Event('submit', {
        bubbles: true,
        cancelable: true,
    });
    form.dispatchEvent(submitEvent);
};

const waitForConnection = (form) => {
    return new Promise((resolve) => {
        form.addEventListener('webauthn:registration:connect', resolve, { once: true });
    });
};

describe('RegistrationController', () => {
    let container;
    let fetchMock;
    let application;

    beforeEach(() => {
        container = mountDOM(`
            <html lang="en">
                <head>
                    <title>WebAuthn Registration Test</title>
                </head>
                <body>
                    <form
                        data-testid="registration-form"
                        data-controller="webauthn--registration"
                        data-action="submit->webauthn--registration#register"
                        data-webauthn--registration-options-url-value="/register/options"
                        data-webauthn--registration-result-url-value="/register/verify"
                    >
                        <input type="text" name="username" value="newuser" data-webauthn--registration-target="username">
                        <select name="attestation" data-webauthn--registration-target="attestation">
                            <option value="none">None</option>
                            <option value="direct">Direct</option>
                        </select>
                        <input type="hidden" data-webauthn--registration-target="result">
                        <button type="submit">Register</button>
                    </form>
                </body>
            </html>
        `);

        // Mock fetch globally
        fetchMock = jest.fn();
        globalThis.fetch = fetchMock;

        // Default mocks
        SimpleWebAuthnBrowser.browserSupportsWebAuthn.mockReturnValue(true);
        SimpleWebAuthnBrowser.platformAuthenticatorIsAvailable.mockResolvedValue(true);
    });

    afterEach(() => {
        if (application) {
            application.stop();
            application = null;
        }
        clearDOM();
        jest.clearAllMocks();
        delete globalThis.fetch;
    });

    describe('Connection and initialization', () => {
        it('connects and dispatches event', async () => {
            let eventDispatched = false;
            const form = getByTestId(container, 'registration-form');

            form.addEventListener('webauthn:registration:connect', () => {
                eventDispatched = true;
            });

            application = startStimulus();

            await waitFor(() => expect(eventDispatched).toBe(true));
        });

        it('has correct target elements', async () => {
            application = startStimulus();
            const form = getByTestId(container, 'registration-form');

            await waitFor(() => {
                const usernameInput = form.querySelector('[data-webauthn--registration-target="username"]');
                const attestationSelect = form.querySelector('[data-webauthn--registration-target="attestation"]');
                const resultInput = form.querySelector('[data-webauthn--registration-target="result"]');

                expect(usernameInput).toBeTruthy();
                expect(attestationSelect).toBeTruthy();
                expect(resultInput).toBeTruthy();
            });
        });
    });

    describe('Successful registration', () => {
        it('registers successfully with API verification', async () => {
            const form = getByTestId(container, 'registration-form');
            const mockOptions = {
                challenge: 'test-challenge',
                rp: { name: 'Test RP', id: 'example.com' },
                user: { id: 'user-id', name: 'newuser', displayName: 'New User' },
                pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            };
            const mockCredential = {
                id: 'credential-id',
                rawId: 'credential-raw-id',
                response: {
                    clientDataJSON: 'data',
                    attestationObject: 'attestation',
                    transports: ['usb', 'nfc'],
                },
                type: 'public-key',
            };
            const mockVerification = { verified: true, registrationInfo: {} };

            let credentialEvent = null;
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvent = e.detail;
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => mockOptions,
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => mockVerification,
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue(mockCredential);

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(fetchMock).toHaveBeenCalledTimes(2);
                expect(credentialEvent).toBeTruthy();
                expect(credentialEvent.credential).toEqual(mockCredential);
            });
        });

        it('registers successfully with form submission', async () => {
            container = mountDOM(`
                <form
                    data-testid="form-submit"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                    data-webauthn--registration-submit-via-form-value="true"
                >
                    <input type="text" name="username" value="newuser">
                    <input type="hidden" data-webauthn--registration-target="result">
                    <button type="submit">Register</button>
                </form>
            `);

            const form = getByTestId(container, 'form-submit');
            const mockCredential = { id: 'credential-id', type: 'public-key' };

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue(mockCredential);

            const submitSpy = jest.spyOn(form, 'submit').mockImplementation(() => {});

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                const resultInput = form.querySelector('[data-webauthn--registration-target="result"]');
                expect(resultInput.value).toBe(JSON.stringify(mockCredential));
                expect(submitSpy).toHaveBeenCalled();
            });
        });

        it('redirects on successful registration when configured', async () => {
            container = mountDOM(`
                <form
                    data-testid="redirect-form"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                    data-webauthn--registration-result-url-value="/register/verify"
                    data-webauthn--registration-success-redirect-uri-value="/profile"
                >
                    <input type="text" name="username" value="newuser">
                    <button type="submit">Register</button>
                </form>
            `);

            // jsdom marks window.location as non-configurable. The
            // controller exposes _redirect() so tests can spy on it on the
            // prototype without fighting jsdom.
            const redirectSpy = jest.spyOn(RegistrationController.prototype, '_redirect').mockImplementation(() => {});

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ verified: true }),
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const form = getByTestId(container, 'redirect-form');
            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            try {
                await waitFor(() => {
                    expect(redirectSpy).toHaveBeenCalledWith('/profile');
                });
            } finally {
                redirectSpy.mockRestore();
            }
        });

        it('sends all registration parameters', async () => {
            container = mountDOM(`
                <form
                    data-testid="full-params-form"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                    data-webauthn--registration-result-url-value="/register/verify"
                >
                    <input type="text" name="username" value="testuser" data-webauthn--registration-target="username">
                    <select name="attestation" data-webauthn--registration-target="attestation">
                        <option value="direct" selected>Direct</option>
                    </select>
                    <select name="residentKey" data-webauthn--registration-target="residentKey">
                        <option value="required" selected>Required</option>
                    </select>
                    <select name="userVerification" data-webauthn--registration-target="userVerification">
                        <option value="required" selected>Required</option>
                    </select>
                    <select name="authenticatorAttachment" data-webauthn--registration-target="authenticatorAttachment">
                        <option value="platform" selected>Platform</option>
                    </select>
                    <button type="submit">Register</button>
                </form>
            `);

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const form = getByTestId(container, 'full-params-form');
            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(fetchMock).toHaveBeenCalledWith(
                    '/register/options',
                    expect.objectContaining({
                        method: 'POST',
                        body: JSON.stringify({
                            username: 'testuser',
                            attestation: 'direct',
                            residentKey: 'required',
                            userVerification: 'required',
                            authenticatorAttachment: 'platform',
                        }),
                    })
                );
            });
        });
    });

    describe('PRF extension results', () => {
        const prfFirst = new Uint8Array([1, 2, 3]).buffer;
        const prfSecond = new Uint8Array([4, 5, 6]).buffer;

        beforeEach(() => {
            if (jest.isMockFunction(SimpleWebAuthnBrowser.bufferToBase64URLString)) {
                SimpleWebAuthnBrowser.bufferToBase64URLString.mockImplementation(
                    jest.requireActual('@simplewebauthn/browser').bufferToBase64URLString
                );
            }
        });

        it('keeps the PRF results out of the verification request', async () => {
            const form = getByTestId(container, 'registration-form');
            let credentialEvent = null;
            let verifyRequestEvent = null;
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvent = e.detail;
            });
            form.addEventListener('webauthn:registration:verify:request', (e) => {
                verifyRequestEvent = e.detail;
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ verified: true }),
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({
                id: 'credential-id',
                rawId: 'credential-raw-id',
                response: { clientDataJSON: 'data', attestationObject: 'attestation' },
                type: 'public-key',
                clientExtensionResults: {
                    credProps: { rk: true },
                    prf: { enabled: true, results: { first: prfFirst, second: prfSecond } },
                },
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(fetchMock).toHaveBeenCalledTimes(2);
            });

            const [url, request] = fetchMock.mock.calls[1];
            expect(url).toBe('/register/verify');
            expect(JSON.parse(request.body)).toEqual({
                id: 'credential-id',
                rawId: 'credential-raw-id',
                response: { clientDataJSON: 'data', attestationObject: 'attestation' },
                type: 'public-key',
                clientExtensionResults: {
                    credProps: { rk: true },
                    prf: { enabled: true },
                },
            });
            expect(JSON.stringify(verifyRequestEvent.credential)).toBe(request.body);
            expect(credentialEvent.credential.clientExtensionResults.prf).toEqual({
                enabled: true,
                results: { first: 'AQID', second: 'BAUG' },
            });
        });

        it('keeps the PRF results out of the result field', async () => {
            container = mountDOM(`
                <form
                    data-testid="prf-form-submit"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                    data-webauthn--registration-submit-via-form-value="true"
                >
                    <input type="text" name="username" value="newuser">
                    <input type="hidden" data-webauthn--registration-target="result">
                    <button type="submit">Register</button>
                </form>
            `);

            const form = getByTestId(container, 'prf-form-submit');
            let credentialEvent = null;
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvent = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({
                id: 'credential-id',
                type: 'public-key',
                clientExtensionResults: { prf: { enabled: true, results: { first: prfFirst } } },
            });

            const submitSpy = jest.spyOn(form, 'submit').mockImplementation(() => {});

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(submitSpy).toHaveBeenCalled();
            });

            const resultInput = form.querySelector('[data-webauthn--registration-target="result"]');
            expect(JSON.parse(resultInput.value)).toEqual({
                id: 'credential-id',
                type: 'public-key',
                clientExtensionResults: { prf: { enabled: true } },
            });
            expect(credentialEvent.credential.clientExtensionResults.prf).toEqual({
                enabled: true,
                results: { first: 'AQID' },
            });
        });
    });

    describe('Secure Payment Confirmation browser-bound signature', () => {
        beforeEach(() => {
            if (jest.isMockFunction(SimpleWebAuthnBrowser.bufferToBase64URLString)) {
                SimpleWebAuthnBrowser.bufferToBase64URLString.mockImplementation(
                    jest.requireActual('@simplewebauthn/browser').bufferToBase64URLString
                );
            }
        });

        it('sends the browser-bound signature as a base64url string for the server to verify', async () => {
            const form = getByTestId(container, 'registration-form');

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ verified: true }),
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({
                id: 'credential-id',
                rawId: 'credential-raw-id',
                response: { clientDataJSON: 'data', attestationObject: 'attestation' },
                type: 'public-key',
                clientExtensionResults: {
                    payment: {
                        browserBoundSignature: { signature: new Uint8Array([0x68, 0x65, 0x6c, 0x6c, 0x6f]).buffer },
                    },
                },
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(fetchMock).toHaveBeenCalledTimes(2);
            });

            const [, request] = fetchMock.mock.calls[1];
            expect(JSON.parse(request.body).clientExtensionResults).toEqual({
                payment: { browserBoundSignature: { signature: 'aGVsbG8' } },
            });
        });
    });

    describe('Error handling', () => {
        it('dispatches unsupported event when browser does not support WebAuthn', async () => {
            SimpleWebAuthnBrowser.browserSupportsWebAuthn.mockReturnValue(false);

            const form = getByTestId(container, 'registration-form');
            let unsupportedEvent = false;

            form.addEventListener('webauthn:unsupported', () => {
                unsupportedEvent = true;
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(unsupportedEvent).toBe(true);
            });
        });

        it('handles options fetch error', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorEvent = null;

            form.addEventListener('webauthn:registration:options:error', (e) => {
                errorEvent = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: false,
                status: 400,
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorEvent).toBeTruthy();
                expect(SimpleWebAuthnBrowser.startRegistration).not.toHaveBeenCalled();
            });
        });

        it('handles network error during options fetch', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorEvent = null;

            form.addEventListener('webauthn:registration:options:error', (e) => {
                errorEvent = e.detail;
            });

            fetchMock.mockRejectedValueOnce(new Error('Network error'));

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorEvent).toBeTruthy();
                expect(errorEvent.error.message).toBe('Network error');
            });
        });

        it('handles WebAuthn registration error', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorEvent = null;

            form.addEventListener('webauthn:registration:error', (e) => {
                errorEvent = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            SimpleWebAuthnBrowser.startRegistration.mockRejectedValue(new Error('User cancelled'));

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorEvent).toBeTruthy();
                expect(errorEvent.error.message).toBe('User cancelled');
            });
        });

        it('handles authenticator error (NotAllowedError)', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorEvent = null;

            form.addEventListener('webauthn:registration:error', (e) => {
                errorEvent = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            const notAllowedError = new Error('The operation either timed out or was not allowed');
            notAllowedError.name = 'NotAllowedError';
            SimpleWebAuthnBrowser.startRegistration.mockRejectedValue(notAllowedError);

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorEvent).toBeTruthy();
                expect(errorEvent.error.name).toBe('NotAllowedError');
            });
        });

        it('handles verification error', async () => {
            const form = getByTestId(container, 'registration-form');
            let verifyErrorEvent = null;

            form.addEventListener('webauthn:registration:verify:error', (e) => {
                verifyErrorEvent = e.detail;
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: false,
                    status: 400,
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(verifyErrorEvent).toBeTruthy();
            });
        });

        it('handles duplicate credential error', async () => {
            const form = getByTestId(container, 'registration-form');
            let verifyErrorEvent = null;

            form.addEventListener('webauthn:registration:verify:error', (e) => {
                verifyErrorEvent = e.detail;
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: false,
                    status: 409,
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(verifyErrorEvent).toBeTruthy();
                expect(verifyErrorEvent.response.status).toBe(409);
            });
        });

        it('includes code and name for WebAuthnError', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorEvent = null;

            form.addEventListener('webauthn:registration:error', (e) => {
                errorEvent = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            const webAuthnError = new Error('Authenticator not responding');
            webAuthnError.name = 'NotReadableError';
            webAuthnError.code = 'ERROR_AUTHENTICATOR_NO_RESPONSE';
            Object.setPrototypeOf(webAuthnError, SimpleWebAuthnBrowser.WebAuthnError.prototype);

            SimpleWebAuthnBrowser.startRegistration.mockRejectedValue(webAuthnError);

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorEvent).toBeTruthy();
                expect(errorEvent.code).toBe('ERROR_AUTHENTICATOR_NO_RESPONSE');
                expect(errorEvent.name).toBe('NotReadableError');
            });
        });
    });

    describe('Form validation', () => {
        it('does not submit when form is invalid', async () => {
            container = mountDOM(`
                <form
                    data-testid="invalid-form"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                >
                    <input type="text" name="username" required data-webauthn--registration-target="username">
                    <button type="submit">Register</button>
                </form>
            `);

            const form = getByTestId(container, 'invalid-form');
            const usernameInput = form.querySelector('input[name="username"]');
            usernameInput.value = ''; // Empty value

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(fetchMock).not.toHaveBeenCalled();
            });
        });

        it('filters out empty optional parameters', async () => {
            container = mountDOM(`
                <form
                    data-testid="empty-params-form"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                >
                    <input type="text" name="username" value="testuser" data-webauthn--registration-target="username">
                    <select name="attestation" data-webauthn--registration-target="attestation">
                        <option value="">None selected</option>
                    </select>
                    <button type="submit">Register</button>
                </form>
            `);

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const form = getByTestId(container, 'empty-params-form');
            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                const callArgs = fetchMock.mock.calls[0][1];
                const body = JSON.parse(callArgs.body);
                expect(body).toEqual({ username: 'testuser' });
                expect(body.attestation).toBeUndefined();
            });
        });
    });

    describe('Events', () => {
        it('dispatches all success events in correct order', async () => {
            const form = getByTestId(container, 'registration-form');
            const events = [];

            form.addEventListener('webauthn:registration:options:request', () => events.push('options:request'));
            form.addEventListener('webauthn:registration:options:success', () => events.push('options:success'));
            form.addEventListener('webauthn:registration:credential', () => events.push('credential'));
            form.addEventListener('webauthn:registration:verify:request', () => events.push('verify:request'));
            form.addEventListener('webauthn:registration:verify:success', () => events.push('verify:success'));

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ verified: true }),
                });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(events).toEqual([
                    'options:request',
                    'options:success',
                    'credential',
                    'verify:request',
                    'verify:success',
                ]);
            });
        });

        it('provides detailed error information in events', async () => {
            const form = getByTestId(container, 'registration-form');
            let errorDetail = null;

            form.addEventListener('webauthn:registration:error', (e) => {
                errorDetail = e.detail;
            });

            fetchMock.mockResolvedValueOnce({
                ok: true,
                json: async () => ({ challenge: 'test', rp: {}, user: {} }),
            });

            const detailedError = new Error('Authenticator not responding');
            detailedError.name = 'NotReadableError';
            SimpleWebAuthnBrowser.startRegistration.mockRejectedValue(detailedError);

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;

            submitForm(form);

            await waitFor(() => {
                expect(errorDetail).toBeTruthy();
                expect(errorDetail.error).toBeTruthy();
                expect(errorDetail.error.name).toBe('NotReadableError');
                expect(errorDetail.error.message).toBe('Authenticator not responding');
            });
        });
    });

    describe('PRF extension', () => {
        // 32 bytes of 0x41 ('A') round-tripped through the same helper the controller uses,
        // so the assertions stay in sync if SimpleWebAuthn ever changes its base64url output.
        const PRF_SALT_BYTES = new Uint8Array(32).fill(0x41).buffer;
        const PRF_SALT_B64 = SimpleWebAuthnBrowser.bufferToBase64URLString(PRF_SALT_BYTES);

        it('decodes base64url PRF inputs to ArrayBuffer before calling startRegistration', async () => {
            const form = getByTestId(container, 'registration-form');

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        challenge: 'test',
                        rp: {},
                        user: {},
                        extensions: { prf: { eval: { first: PRF_SALT_B64 } } },
                    }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(SimpleWebAuthnBrowser.startRegistration).toHaveBeenCalled();
            });

            const call = SimpleWebAuthnBrowser.startRegistration.mock.calls[0][0];
            const first = call.optionsJSON.extensions.prf.eval.first;
            expect(first).toBeInstanceOf(ArrayBuffer);
            expect(first.byteLength).toBe(32);
            expect(new Uint8Array(first).every((b) => b === 0x41)).toBe(true);
        });

        it('encodes PRF results from ArrayBuffer back to base64url on the returned credential', async () => {
            const form = getByTestId(container, 'registration-form');
            const prfBytes = PRF_SALT_BYTES;

            const credentialEvents = [];
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvents.push(e.detail.credential);
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        challenge: 'test',
                        rp: {},
                        user: {},
                        extensions: { prf: { eval: { first: PRF_SALT_B64 } } },
                    }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({
                id: 'cred',
                clientExtensionResults: {
                    prf: { enabled: true, results: { first: prfBytes } },
                },
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(credentialEvents).toHaveLength(1);
            });
            expect(credentialEvents[0].clientExtensionResults.prf.enabled).toBe(true);
            expect(credentialEvents[0].clientExtensionResults.prf.results.first).toBe(PRF_SALT_B64);
        });

        it('decodes per-credential PRF inputs (evalByCredential)', async () => {
            const form = getByTestId(container, 'registration-form');

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        challenge: 'test',
                        rp: {},
                        user: {},
                        extensions: {
                            prf: {
                                evalByCredential: {
                                    'cred-1': { first: PRF_SALT_B64, second: PRF_SALT_B64 },
                                },
                            },
                        },
                    }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(SimpleWebAuthnBrowser.startRegistration).toHaveBeenCalled();
            });
            const inputs =
                SimpleWebAuthnBrowser.startRegistration.mock.calls[0][0].optionsJSON.extensions.prf.evalByCredential[
                    'cred-1'
                ];
            expect(inputs.first).toBeInstanceOf(ArrayBuffer);
            expect(inputs.second).toBeInstanceOf(ArrayBuffer);
        });

        it('passes through credentials that do not use PRF', async () => {
            const form = getByTestId(container, 'registration-form');

            const credentialEvents = [];
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvents.push(e.detail.credential);
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({
                id: 'cred',
                clientExtensionResults: {},
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(credentialEvents).toHaveLength(1);
            });
            expect(credentialEvents[0].clientExtensionResults).toEqual({});
        });
    });

    describe('credBlob extension (CTAP 2.1 §12.2)', () => {
        it('decodes the credBlob input from base64url to ArrayBuffer before calling startRegistration', async () => {
            const form = getByTestId(container, 'registration-form');
            // base64url("hi!") = "aGkh"
            const blobB64 = 'aGkh';

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        challenge: 'test',
                        rp: {},
                        user: {},
                        extensions: { credBlob: blobB64 },
                    }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            SimpleWebAuthnBrowser.startRegistration.mockResolvedValue({ id: 'cred' });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(SimpleWebAuthnBrowser.startRegistration).toHaveBeenCalled();
            });
            const credBlob = SimpleWebAuthnBrowser.startRegistration.mock.calls[0][0].optionsJSON.extensions.credBlob;
            expect(credBlob).toBeInstanceOf(ArrayBuffer);
        });
    });

    describe('native L3 JSON helpers (parseCreationOptionsFromJSON / toJSON)', () => {
        // jsdom does not ship the L3 helpers; the AuthenticationController test
        // suite already exercises the SimpleWebAuthn fallback path. Here we
        // explicitly install the natives and check that the controller prefers
        // them when available, bypassing SimpleWebAuthn entirely.

        let originalPublicKeyCredential;
        let originalNavigator;

        beforeEach(() => {
            originalPublicKeyCredential = globalThis.PublicKeyCredential;
            originalNavigator = globalThis.navigator;
        });

        afterEach(() => {
            if (originalPublicKeyCredential === undefined) {
                delete globalThis.PublicKeyCredential;
            } else {
                Object.defineProperty(globalThis, 'PublicKeyCredential', {
                    value: originalPublicKeyCredential,
                    configurable: true,
                });
            }
            if (originalNavigator) {
                Object.defineProperty(globalThis, 'navigator', {
                    value: originalNavigator,
                    configurable: true,
                });
            }
        });

        it('uses parseCreationOptionsFromJSON + navigator.credentials.create() when available', async () => {
            const form = getByTestId(container, 'registration-form');

            const parseSpy = jest.fn((json) => ({ __parsed: json }));
            Object.defineProperty(globalThis, 'PublicKeyCredential', {
                value: {
                    parseCreationOptionsFromJSON: parseSpy,
                    parseRequestOptionsFromJSON: jest.fn(),
                },
                configurable: true,
            });
            const credentialJson = {
                id: 'native-cred',
                type: 'public-key',
                rawId: 'native-cred',
                response: { clientDataJSON: 'd', attestationObject: 'a' },
                clientExtensionResults: {},
            };
            const createMock = jest.fn().mockResolvedValue({ toJSON: () => credentialJson });
            Object.defineProperty(globalThis, 'navigator', {
                value: { credentials: { create: createMock } },
                configurable: true,
            });

            fetchMock
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ challenge: 'test', rp: {}, user: {} }),
                })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            const credentialEvents = [];
            form.addEventListener('webauthn:registration:credential', (e) => {
                credentialEvents.push(e.detail.credential);
            });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(createMock).toHaveBeenCalledTimes(1);
            });
            expect(parseSpy).toHaveBeenCalledTimes(1);
            expect(SimpleWebAuthnBrowser.startRegistration).not.toHaveBeenCalled();
            const callArg = createMock.mock.calls[0][0];
            expect(callArg.publicKey).toEqual({ __parsed: { challenge: 'test', rp: {}, user: {} } });
            expect(callArg.signal).toBeInstanceOf(AbortSignal);
            expect(credentialEvents[0]).toEqual(credentialJson);
        });

        it('forwards mediation: "conditional" on the native path when autoRegister is enabled', async () => {
            container = mountDOM(`
                <form
                    data-testid="auto-register-form"
                    data-controller="webauthn--registration"
                    data-action="submit->webauthn--registration#register"
                    data-webauthn--registration-options-url-value="/register/options"
                    data-webauthn--registration-auto-register-value="true"
                >
                </form>
            `);
            const form = getByTestId(container, 'auto-register-form');

            Object.defineProperty(globalThis, 'PublicKeyCredential', {
                value: {
                    parseCreationOptionsFromJSON: (json) => json,
                    parseRequestOptionsFromJSON: jest.fn(),
                },
                configurable: true,
            });
            const createMock = jest.fn().mockResolvedValue({ toJSON: () => ({ id: 'cred' }) });
            Object.defineProperty(globalThis, 'navigator', {
                value: { credentials: { create: createMock } },
                configurable: true,
            });

            fetchMock
                .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: 'x' }) })
                .mockResolvedValueOnce({ ok: true, json: async () => ({ verified: true }) });

            const connectionPromise = waitForConnection(form);
            application = startStimulus();
            await connectionPromise;
            submitForm(form);

            await waitFor(() => {
                expect(createMock).toHaveBeenCalledTimes(1);
            });
            expect(createMock.mock.calls[0][0].mediation).toBe('conditional');
        });

        describe('SPC registration serialization', () => {
            const fixturePath = resolve(__dirname, '../../../../tests/fixtures/spc/registration-with-bbk.json');
            const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
            const expected = fixture.credential;
            const signature = expected.clientExtensionResults.payment.browserBoundSignature.signature;
            const standardBase64 = Buffer.from(signature, 'base64url').toString('base64');
            const liveBuffer = () => Uint8Array.from(Buffer.from(signature, 'base64url')).buffer;
            const proof = (value) => ({ payment: { browserBoundSignature: { signature: value } } });
            const conflictingProof = () => {
                const bytes = Buffer.from(signature, 'base64url');
                bytes[0] ^= 1;
                return proof(bytes.toString('base64url'));
            };

            const mockNative = (parsers = ['creation', 'request']) => {
                const parseCreation = jest.fn((optionsJSON) => ({ ...optionsJSON, challenge: new ArrayBuffer(32) }));
                const parseRequest = jest.fn();
                const create = jest.fn();
                Object.defineProperty(globalThis, 'PublicKeyCredential', {
                    value: {
                        ...(parsers.includes('creation') ? { parseCreationOptionsFromJSON: parseCreation } : {}),
                        ...(parsers.includes('request') ? { parseRequestOptionsFromJSON: parseRequest } : {}),
                    },
                    configurable: true,
                });
                Object.defineProperty(globalThis, 'navigator', {
                    value: { credentials: { create } },
                    configurable: true,
                });
                return { parseCreation, parseRequest, create };
            };

            const mockCredential = (live, json) => {
                const getClientExtensionResults = jest.fn(() => live);
                const toJSON = jest.fn(() => json);
                return { getClientExtensionResults, toJSON };
            };

            const register = async ({
                options = fixture.options.default,
                transport = 'post',
                conditional = false,
                redirect = false,
            } = {}) => {
                const form = getByTestId(container, 'registration-form');
                form.setAttribute('data-webauthn--registration-submit-via-form-value', String(transport === 'form'));
                form.setAttribute('data-webauthn--registration-auto-register-value', String(conditional));
                if (redirect) {
                    form.setAttribute('data-webauthn--registration-success-redirect-uri-value', '/done');
                }
                form.submit = jest.fn();
                const onCredential = jest.fn();
                const onError = jest.fn();
                form.addEventListener('webauthn:registration:credential', onCredential);
                form.addEventListener('webauthn:registration:error', onError);
                fetchMock
                    .mockResolvedValue({ ok: true, json: async () => ({ verified: true }) })
                    .mockResolvedValueOnce({ ok: true, json: async () => options });
                const connection = waitForConnection(form);
                application = startStimulus();
                await connection;
                submitForm(form);

                return {
                    onCredential,
                    onError,
                    submit: form.submit,
                    result: form.querySelector('[data-webauthn--registration-target="result"]'),
                };
            };

            const waitForSubmission = async (transport, { submit, result }) => {
                if (transport === 'form') {
                    await waitFor(() => {
                        if (submit.mock.calls.length === 0) {
                            throw new Error('Waiting for form submission');
                        }
                    });
                    return JSON.parse(result.value);
                }
                await waitFor(() => {
                    if (fetchMock.mock.calls.length < 2) {
                        throw new Error('Waiting for verification POST');
                    }
                });
                return JSON.parse(fetchMock.mock.calls[1][1].body);
            };

            it.each([
                ['post', 'default', {}],
                ['form', 'explicit', { payment: {} }],
                ['form', 'default', { payment: {} }],
                ['post', 'explicit', {}],
            ])('recovers the missing signature on %s with %s preferences', async (transport, variant, extensions) => {
                const { create, parseCreation, parseRequest } = mockNative();
                const json = {
                    ...expected,
                    clientExtensionResults: { ...extensions, credProps: { rk: true } },
                };
                const credential = mockCredential(
                    { ...proof(liveBuffer()), credProps: { rk: false }, unrelated: 'live-only' },
                    json
                );
                create.mockResolvedValue(credential);
                const flow = await register({ options: fixture.options[variant], transport });

                const payload = await waitForSubmission(transport, flow);
                expect(payload).toEqual({
                    ...expected,
                    clientExtensionResults: { ...proof(signature), credProps: { rk: true } },
                });
                expect(flow.onError).not.toHaveBeenCalled();
                expect(flow.onCredential).toHaveBeenCalledTimes(1);
                expect(flow.submit).toHaveBeenCalledTimes(transport === 'form' ? 1 : 0);
                expect(fetchMock).toHaveBeenCalledTimes(transport === 'form' ? 1 : 2);
                expect(parseCreation).toHaveBeenCalledWith(fixture.options[variant]);
                expect(parseRequest).not.toHaveBeenCalled();
                expect(create).toHaveBeenCalledTimes(1);
                expect(create).toHaveBeenCalledWith({
                    publicKey: { ...fixture.options[variant], challenge: expect.any(ArrayBuffer) },
                    signal: expect.any(AbortSignal),
                });
                expect(credential.getClientExtensionResults).toHaveBeenCalledTimes(1);
                expect(credential.toJSON).toHaveBeenCalledTimes(1);
                expect(credential.getClientExtensionResults.mock.invocationCallOrder[0]).toBeLessThan(
                    credential.toJSON.mock.invocationCallOrder[0]
                );
                expect(json.clientExtensionResults).toEqual({ ...extensions, credProps: { rk: true } });
                expect(SimpleWebAuthnBrowser.startRegistration).not.toHaveBeenCalled();
            });

            it.each([
                ['serialized proof only', 'post', () => ({}), () => proof(signature), proof(signature)],
                [
                    'equivalent encodings',
                    'form',
                    () => proof(liveBuffer()),
                    () => proof(standardBase64),
                    proof(standardBase64),
                ],
                ['live string recovery', 'post', () => proof(standardBase64), () => undefined, proof(signature)],
                ['missing proof', 'post', () => ({}), () => undefined, undefined],
                ['empty payment dictionary', 'post', () => ({ payment: {} }), () => ({ payment: {} }), { payment: {} }],
            ])(
                'handles %s without rewriting the signed response',
                async (_label, transport, live, serialized, result) => {
                    const { create } = mockNative();
                    const json = { ...expected };
                    delete json.clientExtensionResults;
                    const results = serialized();
                    const credential = mockCredential(
                        live(),
                        results === undefined ? json : { ...json, clientExtensionResults: results }
                    );
                    create.mockResolvedValue(credential);

                    const flow = await register({ transport });
                    const payload = await waitForSubmission(transport, flow);

                    expect(payload).toEqual(result === undefined ? json : { ...json, clientExtensionResults: result });
                    expect(flow.onError).not.toHaveBeenCalled();
                }
            );

            it.each(['post', 'form'])(
                'keeps PRF secrets out of the %s payload after recovering the signature',
                async (transport) => {
                    const { create } = mockNative();
                    const prf = { enabled: true, results: { first: 'AQID' } };
                    create.mockResolvedValue(
                        mockCredential(proof(liveBuffer()), { ...expected, clientExtensionResults: { prf } })
                    );

                    const flow = await register({ transport });
                    const payload = await waitForSubmission(transport, flow);

                    expect(flow.onCredential).toHaveBeenCalledWith(
                        expect.objectContaining({
                            detail: {
                                credential: {
                                    ...expected,
                                    clientExtensionResults: {
                                        ...proof(signature),
                                        prf: { enabled: true, results: { first: 'AQID' } },
                                    },
                                },
                            },
                        })
                    );
                    expect(payload).toEqual({
                        ...expected,
                        clientExtensionResults: { ...proof(signature), prf: { enabled: true } },
                    });
                }
            );

            it('snapshots the live proof before native serialization', async () => {
                const { create } = mockNative();
                const buffer = liveBuffer();
                const credential = mockCredential(proof(buffer), {});
                credential.toJSON.mockImplementation(() => {
                    new Uint8Array(buffer).fill(0);
                    return { ...expected, clientExtensionResults: {} };
                });
                create.mockResolvedValue(credential);

                const flow = await register();

                expect(await waitForSubmission('post', flow)).toEqual(expected);
            });

            describe.each(['post', 'form'])('invalid proof on %s transport', (transport) => {
                afterEach(() => {
                    jest.restoreAllMocks();
                });

                it.each([
                    ['different signature lengths', () => proof(liveBuffer()), () => proof('AQID')],
                    ['conflicting bytes of the same length', () => proof(liveBuffer()), conflictingProof],
                    ['null live results', () => null, () => proof(signature)],
                    ['list of live results', () => [], () => proof(signature)],
                    ['null live payment', () => ({ payment: null }), () => proof(signature)],
                    ['empty live buffer', () => proof(new ArrayBuffer(0)), () => proof(signature)],
                    ['null serialized results', () => proof(liveBuffer()), () => null],
                    ['list of serialized payment fields', () => proof(liveBuffer()), () => ({ payment: [] })],
                    [
                        'null signature dictionary',
                        () => proof(liveBuffer()),
                        () => ({ payment: { browserBoundSignature: null } }),
                    ],
                    [
                        'missing signature member',
                        () => proof(liveBuffer()),
                        () => ({ payment: { browserBoundSignature: {} } }),
                    ],
                    ['empty serialized signature', () => proof(liveBuffer()), () => proof('')],
                    ['mixed encodings', () => proof(liveBuffer()), () => proof('A_-+')],
                    ['malformed padding', () => proof(liveBuffer()), () => proof('AA=')],
                    ['whitespace after the signature', () => proof(liveBuffer()), () => proof(signature + '\n')],
                ])('stops on %s', async (_label, live, serialized) => {
                    const { create } = mockNative();
                    const redirect = jest.spyOn(RegistrationController.prototype, '_redirect');
                    create.mockResolvedValue(
                        mockCredential(live(), { ...expected, clientExtensionResults: serialized() })
                    );

                    const flow = await register({ transport, redirect: true });

                    await waitFor(() => expect(flow.onError).toHaveBeenCalledTimes(1));
                    expect(flow.onError.mock.calls[0][0].detail).toEqual({ error: expect.anything() });
                    expect(flow.onCredential).not.toHaveBeenCalled();
                    expect(flow.submit).not.toHaveBeenCalled();
                    expect(flow.result.value).toBe('');
                    expect(fetchMock).toHaveBeenCalledTimes(1);
                    expect(redirect).not.toHaveBeenCalled();
                    expect(create).toHaveBeenCalledTimes(1);
                    expect(SimpleWebAuthnBrowser.startRegistration).not.toHaveBeenCalled();
                });
            });

            it.each([
                ['no extension', {}],
                ['no flag', { payment: {} }],
                ['false', { payment: { isPayment: false } }],
                ['null', { payment: { isPayment: null } }],
                ['string', { payment: { isPayment: 'true' } }],
                ['integer', { payment: { isPayment: 1 } }],
            ])('leaves native ordinary registration unchanged with %s', async (_label, extensions) => {
                const { create } = mockNative();
                const json = { ...expected, clientExtensionResults: {} };
                const credential = mockCredential(proof(liveBuffer()), json);
                create.mockResolvedValue(credential);

                const flow = await register({ options: { ...fixture.options.default, extensions } });

                expect(await waitForSubmission('post', flow)).toEqual(json);
                expect(credential.getClientExtensionResults).not.toHaveBeenCalled();
                expect(credential.toJSON).toHaveBeenCalledTimes(1);
            });

            it.each([
                ['creation parser only', ['creation']],
                ['request parser only', ['request']],
                ['neither native parser', []],
            ])('keeps SimpleWebAuthn buffer handling with %s', async (_label, parsers) => {
                const { create, parseCreation } = mockNative(parsers);
                SimpleWebAuthnBrowser.startRegistration.mockResolvedValueOnce({
                    ...expected,
                    clientExtensionResults: proof(liveBuffer()),
                });

                const flow = await register();

                expect(await waitForSubmission('post', flow)).toEqual(expected);
                expect(SimpleWebAuthnBrowser.startRegistration).toHaveBeenCalledTimes(1);
                expect(create).not.toHaveBeenCalled();
                expect(parseCreation).not.toHaveBeenCalled();
            });

            it('supports conditional registration with preferred resident keys', async () => {
                const { create, parseCreation } = mockNative();
                const options = {
                    ...fixture.options.default,
                    authenticatorSelection: {
                        authenticatorAttachment: 'platform',
                        userVerification: 'required',
                        residentKey: 'preferred',
                    },
                };
                create.mockResolvedValue(
                    mockCredential(proof(liveBuffer()), { ...expected, clientExtensionResults: {} })
                );

                const flow = await register({ options, conditional: true });

                expect(await waitForSubmission('post', flow)).toEqual(expected);
                expect(parseCreation).toHaveBeenCalledWith(options);
                expect(create.mock.calls[0][0].mediation).toBe('conditional');
            });

            it.each([
                [
                    'cancellation',
                    (create) => create.mockRejectedValue(new DOMException('Aborted', 'AbortError')),
                    'Aborted',
                ],
                ['null credential', (create) => create.mockResolvedValue(null), 'returned null'],
            ])('preserves %s without submission or a second ceremony', async (_label, finish, reason) => {
                const { create } = mockNative();
                finish(create);

                const flow = await register();

                await waitFor(() => expect(flow.onError).toHaveBeenCalledTimes(1));
                expect(flow.onError.mock.calls[0][0].detail.error.message).toContain(reason);
                expect(flow.onCredential).not.toHaveBeenCalled();
                expect(flow.submit).not.toHaveBeenCalled();
                expect(fetchMock).toHaveBeenCalledTimes(1);
                expect(create).toHaveBeenCalledTimes(1);
                expect(SimpleWebAuthnBrowser.startRegistration).not.toHaveBeenCalled();
            });
        });
    });
});
