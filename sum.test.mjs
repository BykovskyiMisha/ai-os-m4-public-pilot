import assert from 'node:assert/strict';
import { add } from './sum.mjs';
assert.equal(add(2, 3), 5);
assert.equal(add(-1, 2), 1);
