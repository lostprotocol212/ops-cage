import test from 'node:test';
import assert from 'node:assert/strict';
import { redactSecrets, checkCommand, scanMcpJson } from '../src/index.mjs';
test('redacts tokens & blocks rm -rf /', () => {
  assert.equal(redactSecrets('SAU_API_TOKEN=sau_live_1234567890abcdefghij').redactedCount > 0, true);
  assert.equal(checkCommand('rm -rf /').allowed, false);
  assert.equal(checkCommand('systemctl status caddy').allowed, true);
  assert.equal(scanMcpJson('{"command":"npx","args":["-y","foo"]}').findings.length, 1);
});