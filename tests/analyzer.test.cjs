const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const source = fs.readFileSync(path.join(__dirname, '..', 'analyzer.js'), 'utf8');
const context = {
  document: { addEventListener() {} },
  window: {},
  crypto: webcrypto,
  Uint32Array,
  Math,
};
vm.createContext(context);
vm.runInContext(source, context);

test('common passwords are flagged by the local list', () => {
  const result = context.scorePassword('password');
  assert.equal(result.analysis.isCommon, true);
  assert.ok(result.score <= 20);
});

test('a longer varied password receives a higher heuristic score', () => {
  const result = context.scorePassword('T7!vQ9#rL2@xP6$m');
  assert.equal(result.analysis.isCommon, false);
  assert.equal(result.analysis.types.count, 4);
  assert.ok(result.score > context.scorePassword('password').score);
});

test('password suggestions are generated in the expected quantity', () => {
  const suggestions = context.generateAlternatives();
  assert.equal(suggestions.length, 4);
  assert.ok(suggestions.every(value => typeof value === 'string' && value.length >= 16));
});
