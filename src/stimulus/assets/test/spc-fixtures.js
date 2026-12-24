import fs from 'node:fs';
import path from 'node:path';

// Babel runs the monorepo's Jest tests as CommonJS, so __dirname is stable from either test working directory.
const directory = path.resolve(__dirname, '../../../../tests/fixtures/spc');

function readFixture(file) {
    try {
        const fixture = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (typeof fixture !== 'object' || fixture === null || Array.isArray(fixture)) {
            throw new Error('Expected a JSON object');
        }
        return fixture;
    } catch (cause) {
        throw new Error(`Cannot read SPC fixture ${file}: ${cause.message}`, { cause });
    }
}

export function loadSpcFixture(name, fixturesDirectory = directory) {
    const manifestPath = path.join(fixturesDirectory, 'manifest.json');
    const manifest = readFixture(manifestPath);
    if (manifest.version !== 1 || !manifest.cases || Array.isArray(manifest.cases)) {
        throw new Error(`Invalid SPC fixture manifest ${manifestPath}`);
    }

    const specification = manifest.cases[name];
    if (
        !specification ||
        !/^[a-z0-9-]+$/.test(name) ||
        ![`${name}.json`, `browser/${name}.json`].includes(specification.file)
    ) {
        throw new Error(`Missing or invalid SPC fixture entry ${name} in ${manifestPath}`);
    }

    const file = path.join(fixturesDirectory, specification.file);
    const payload = readFixture(file);
    if (payload.version !== 1 || !payload.options || !payload.credential) {
        throw new Error(`Invalid SPC fixture payload ${file}`);
    }

    return { specification, payload };
}
