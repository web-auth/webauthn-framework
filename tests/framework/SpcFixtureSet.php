<?php

declare(strict_types=1);

namespace Webauthn\Tests;

use function in_array;
use const JSON_THROW_ON_ERROR;
use JsonException;
use RuntimeException;
use stdClass;

final readonly class SpcFixtureSet
{
    private stdClass $manifest;

    public function __construct(
        private string $directory = __DIR__ . '/../fixtures/spc'
    ) {
        $manifest = $this->read('manifest.json');
        if (($manifest->version ?? null) !== 1 || ! ($manifest->cases ?? null) instanceof stdClass) {
            throw new RuntimeException('Invalid SPC fixture manifest in ' . $directory);
        }
        $this->manifest = $manifest->cases;
    }

    /**
     * @return array{specification: stdClass, payload: stdClass}
     */
    public function case(string $name): array
    {
        $spec = $this->manifest->{$name} ?? null;
        if (! $spec instanceof stdClass || preg_match('/\A[a-z0-9-]+\z/', $name) !== 1
            || ! in_array($spec->file ?? null, [$name . '.json', 'browser/' . $name . '.json'], true)) {
            throw new RuntimeException('Missing or invalid SPC fixture entry: ' . $name);
        }
        $payload = $this->read($spec->file);
        if (($payload->version ?? null) !== 1 || ! ($payload->credential ?? null) instanceof stdClass
            || ! ($payload->options ?? null) instanceof stdClass) {
            throw new RuntimeException('Invalid SPC fixture payload: ' . $spec->file);
        }

        return [
            'specification' => $spec,
            'payload' => $payload,
        ];
    }

    private function read(string $file): stdClass
    {
        $path = $this->directory . '/' . $file;
        if (! is_file($path) || ! is_readable($path) || ($contents = file_get_contents($path)) === false) {
            throw new RuntimeException('Cannot read SPC fixture: ' . $path);
        }
        try {
            $data = json_decode($contents, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException('Malformed SPC fixture: ' . $path, previous: $exception);
        }
        $data instanceof stdClass || throw new RuntimeException('Expected an SPC fixture object: ' . $path);

        return $data;
    }
}
