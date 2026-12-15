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
