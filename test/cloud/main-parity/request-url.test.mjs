import assert from 'node:assert/strict';
import test from 'node:test';
import { mainParityRequestUrl } from './request-url.mjs';

test('parity runner URL retains the key path segment before suite', () => {
  const url = mainParityRequestUrl('https://worker.example', 'offline-fixture-key', 'map2');
  assert.equal(url.origin, 'https://worker.example');
  assert.equal(url.pathname, '/offline-fixture-key/map2');
  assert.equal(url.search, '');
});

test('parity runner URL rejects non-origin or non-HTTPS input', () => {
  assert.throws(() => mainParityRequestUrl('http://worker.example', 'fixture-key', 'core'), /HTTPS origin/);
  assert.throws(() => mainParityRequestUrl('https://worker.example/path', 'fixture-key', 'core'), /HTTPS origin/);
});
