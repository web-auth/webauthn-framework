import { Buffer } from 'node:buffer';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadSpcFixture } from './spc-fixtures.js';

describe('shared SPC fixtures', () => {
    it.each([
        ['registration-with-bbk', 'registration', true],
        ['packed-registration', 'registration', true],
        ['payment-assertion', 'payment', null],
    ])('loads %s using the monorepo manifest', (name, ceremony, present) => {
        const { specification, payload } = loadSpcFixture(name);
        expect(specification.ceremony).toBe(ceremony);
        expect(specification.registrationPaymentPresent).toBe(present);
        expect(payload.credential.id).toBe(payload.credential.rawId);
        expect(payload.credential.clientExtensionResults.payment.browserBoundSignature.signature).toMatch(/^[\w-]+$/);
    });

    it.each(['packed-registration', 'payment-assertion'])('preserves the original signed bytes for %s', (name) => {
        const { payload } = loadSpcFixture(name);
        expect(payload.credential.response.clientDataJSON).toBe(payload.expectedClientDataJSON);
    });

    it('records browser method data and payment details independently of the server options', () => {
        const { payload } = loadSpcFixture('payment-assertion');
        const { options, expectedPaymentRequest } = payload;
        const { instrument, payeeName, total } = options.extensions.payment;
        const asHex = (value) => Buffer.from(value, 'base64url').toString('hex');

        expect(expectedPaymentRequest).toStrictEqual({
            methodData: [
                {
                    supportedMethods: 'secure-payment-confirmation',
                    data: {
                        rpId: options.rpId,
                        challenge: asHex(options.challenge),
                        credentialIds: options.allowCredentials.map(({ id }) => asHex(id)),
                        payeeName,
                        instrument,
                    },
                },
            ],
            details: { total: { label: 'Total', amount: total } },
        });
    });

    it.each([
        ['chrome-top-level-registration', 'registration', false],
        ['chrome-iframe-registration', 'registration', false],
        ['chrome-top-level-payment', 'payment', null],
        ['chrome-iframe-payment', 'payment', null],
    ])('loads the unmodified Chrome capture for %s', (name, ceremony, present) => {
        const { specification, payload } = loadSpcFixture(name);
        expect(specification.ceremony).toBe(ceremony);
        expect(specification.registrationPaymentPresent).toBe(present);
        expect(payload.credential.response.clientDataJSON).toBe(payload.expectedClientDataJSON);
        expect(payload.credential.clientExtensionResults).toEqual({});
    });

    it('identifies a missing manifest entry', () => {
        expect(() => loadSpcFixture('unknown-payment')).toThrow(/unknown-payment.*manifest\.json/);
    });

    it('reports the path of a missing directory', () => {
        expect(() => loadSpcFixture('example', '/nonexistent-spc-fixture-directory')).toThrow(
            /nonexistent-spc-fixture-directory.*manifest\.json/
        );
    });

    it('reports a missing or malformed credential file', () => {
        const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'spc-fixtures-'));
        const name = 'broken-registration';
        const filename = `${name}.json`;
        try {
            fs.writeFileSync(
                path.join(directory, 'manifest.json'),
                JSON.stringify({ version: 1, cases: { [name]: { file: filename } } })
            );
            expect(() => loadSpcFixture(name, directory)).toThrow(filename);
            fs.writeFileSync(path.join(directory, filename), '{');
            expect(() => loadSpcFixture(name, directory)).toThrow(filename);
        } finally {
            fs.rmSync(directory, { recursive: true, force: true });
        }
    });
});
