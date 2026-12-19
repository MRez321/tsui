import test from 'node:test';
import assert from 'node:assert/strict';
import {
  neutralizeCsvCell,
  validatePassword,
  validateReason,
  validateScoringWeights,
  validateTimeWindow,
  validateTtlSeconds,
} from './validators';

test('validateTimeWindow accepts valid range and rejects excessive span', () => {
  assert.equal(validateTimeWindow('2026-12-01T00:00:00Z', '2026-12-10T00:00:00Z', 30), null);
  assert.match(
    validateTimeWindow('2026-11-01T00:00:00Z', '2026-12-15T00:00:00Z', 30) || '',
    /cannot exceed 30 days/
  );
  assert.match(
    validateTimeWindow('2026-12-15T00:00:00Z', '2026-12-10T00:00:00Z', 30) || '',
    /after start time/
  );
});

test('validateScoringWeights enforces sum of 1000', () => {
  const valid = validateScoringWeights({ threat_intel: 250, exfiltration: 250, c2: 200, dga: 150, resolution: 100, volume: 50 });
  assert.equal(valid.valid, true);
  assert.equal(valid.total, 1000);

  const invalid = validateScoringWeights({ threat_intel: 250, exfiltration: 200 });
  assert.equal(invalid.valid, false);
  assert.equal(invalid.total, 450);
});

test('validateTtlSeconds checks 60..86400 integer bounds', () => {
  assert.equal(validateTtlSeconds(3600), null);
  assert.ok(validateTtlSeconds(30));
  assert.ok(validateTtlSeconds(90000));
});

test('validateReason and validatePassword enforce length limits', () => {
  assert.equal(validateReason('Valid justification'), null);
  assert.ok(validateReason('no', 3));
  assert.equal(validatePassword('CorrectHorseBattery1!'), null);
  assert.ok(validatePassword('short'));
});

test('neutralizeCsvCell prefixes formula characters and quotes commas', () => {
  assert.equal(neutralizeCsvCell('=CMD|calc'), "'=CMD|calc");
  assert.equal(neutralizeCsvCell('normal,value'), '"normal,value"');
  assert.equal(neutralizeCsvCell('example.test'), 'example.test');
});
