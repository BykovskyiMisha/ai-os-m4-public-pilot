// Credential-free offline verifier. No network, Git, agent or package installation.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdtemp, writeFile, rm, open, realpath } from 'node:fs/promises';
import { join, dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { execFile } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export const baseSource = 'export function add(a, b) { return a - b; }\n';
export const fixedSource = 'export function add(a, b) { return a + b; }\n';
export const testSource = "import assert from 'node:assert/strict';\nimport { add } from './sum.mjs';\nassert.equal(add(2, 3), 5);\nassert.equal(add(-1, 2), 1);\n";
export const sha256 = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
const blob = bytes => createHash('sha1').update('blob ' + Buffer.byteLength(bytes) + '\0').update(bytes).digest('hex');
export const expectedPatch = 'diff --git a/sum.mjs b/sum.mjs\nindex ' + blob(baseSource) + '..' + blob(fixedSource)
  + ' 100644\n--- a/sum.mjs\n+++ b/sum.mjs\n@@ -1 +1 @@\n-' + baseSource + '+' + fixedSource;
export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
// Public-key verification for the future inactive workflow. Trust/pins must be
// installed independently in protected Owner-controlled settings, never inputs.
export function validateOwnerRequest(wire, ownerSpkiHex, trustedPinsWire, context, now = Date.now()) {
  const fail = () => { throw Error('OWNER_REQUEST_REJECTED'); };
  const json = (text, maximum) => {
    if (typeof text !== 'string' || Buffer.byteLength(text) > maximum) fail();
    const value = JSON.parse(text); if (canonical(value) !== text) fail(); return value;
  };
  const keys = (value, expected) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join(',') !== [...expected].sort().join(',')) fail();
  };
  const envelope = json(wire, 16384); keys(envelope, ['payload','signature']);
  if (!/^[0-9a-f]{128}$/.test(envelope.signature) || typeof ownerSpkiHex !== 'string'
    || !/^[0-9a-f]{88}$/.test(ownerSpkiHex)) fail();
  const key = createPublicKey({key:Buffer.from(ownerSpkiHex,'hex'),type:'spki',format:'der'});
  if (key.asymmetricKeyType !== 'ed25519' || !verify(null,
    Buffer.from('AIOS:EXTERNAL-IMPORT:OWNER-REQUEST:TEST:V1\n'+envelope.payload),key,Buffer.from(envelope.signature,'hex'))) fail();
  const r = json(envelope.payload, 12000); const pins = json(trustedPinsWire, 8192);
  keys(r,['schema','testOnly','classification','taskId','taskVersion','runId','nonce','issuedAt','expiresAt','pins']);
  keys(pins,['repositoryId','githubRepositoryId','githubRepository','baseSha','baseBundleSha256','instructionSha256',
    'workflowPath','workflowCommitSha','workflowSha256','codexActionCommitSha','verifierSha256','nodeVersion','codexVersion','model']);
  if (!Object.values(pins).every(x=>typeof x==='string')
    || !['taskId','taskVersion','runId','nonce','issuedAt','expiresAt'].every(k=>typeof r[k]==='string')) fail();
  if (canonical(r.pins) !== trustedPinsWire || r.schema !== 'aios/external-import-request/test/v1'
    || r.testOnly !== true || r.classification !== 'PUBLIC_SYNTHETIC') fail();
  const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  if (![r.taskId,r.runId,pins.repositoryId].every(x=>typeof x==='string'&&uuid.test(x))
    || !/^[1-9][0-9]{0,18}$/.test(r.taskVersion) || BigInt(r.taskVersion)>9223372036854775807n
    || !/^[1-9][0-9]{0,18}$/.test(pins.githubRepositoryId) || BigInt(pins.githubRepositoryId)>9223372036854775807n || !/^[0-9a-f]{64}$/.test(r.nonce)
    || !/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/.test(pins.githubRepository)) fail();
  for (const field of ['baseSha','workflowCommitSha','codexActionCommitSha']) if (!/^[0-9a-f]{40}$/.test(pins[field])) fail();
  for (const field of ['baseBundleSha256','instructionSha256','workflowSha256','verifierSha256']) if (!/^sha256:[0-9a-f]{64}$/.test(pins[field])) fail();
  if (pins.nodeVersion!=='v24.21.0' || process.version!==pins.nodeVersion || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(pins.codexVersion)
    || !/^[a-z0-9][a-z0-9._-]{0,80}$/.test(pins.model) || pins.workflowPath!=='.github/workflows/m4-codex-test-only.yml') fail();
  for (const stamp of [r.issuedAt,r.expiresAt]) if (typeof stamp!=='string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(stamp)
    || !Number.isFinite(Date.parse(stamp)) || new Date(stamp).toISOString()!==stamp) fail();
  if (!Number.isFinite(now) || Date.parse(r.issuedAt)>now+2000 || Date.parse(r.expiresAt)<=now
    || Date.parse(r.expiresAt)<=Date.parse(r.issuedAt) || Date.parse(r.expiresAt)-Date.parse(r.issuedAt)>3600000
    || context.repository!==pins.githubRepository || context.repositoryId!==pins.githubRepositoryId
    || context.workflowCommit!==pins.workflowCommitSha || context.runAttempt!=='1' || context.private!==false
    || context.eventName!=='workflow_dispatch') fail();
  return Object.freeze({request:r,requestSha256:sha256(wire)});
}
export async function readPatch(path) {
  if (resolve(path) !== path || await realpath(dirname(path)) !== dirname(path)) throw Error('PATCH_PATH_REJECTED');
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await fd.stat();
    if (!before.isFile() || before.nlink !== 1 || before.size < 1 || before.size > 8192) throw Error('PATCH_FILE_REJECTED');
    const buffer = Buffer.alloc(8193); const { bytesRead } = await fd.read(buffer, 0, buffer.length, 0);
    const after = await fd.stat();
    if (bytesRead !== before.size || after.size !== before.size || after.ino !== before.ino || after.dev !== before.dev
      || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1) throw Error('PATCH_CHANGED');
    const bytes = buffer.subarray(0, bytesRead); const text = bytes.toString('utf8');
    if (!Buffer.from(text).equals(bytes)) throw Error('PATCH_ENCODING'); return text;
  } finally { await fd.close(); }
}
export async function verifyPatch(patch, requestSha256) {
  if (process.version !== 'v24.21.0') throw Error('NODE_VERSION_MISMATCH');
  if (typeof patch !== 'string' || Buffer.byteLength(patch) > 8192 || patch !== expectedPatch) throw Error('PATCH_REJECTED');
  if (!/^sha256:[0-9a-f]{64}$/.test(requestSha256)) throw Error('REQUEST_DIGEST_REJECTED');
  if (Buffer.byteLength(fixedSource) > 1024 || Buffer.byteLength(testSource) > 1024
    || Buffer.byteLength(fixedSource + testSource) > 1536) throw Error('FIXTURE_LIMIT');
  const directory = await mkdtemp(join(tmpdir(), 'm4-github-patch-test-'));
  try {
    await writeFile(join(directory, 'sum.test.mjs'), testSource, { flag: 'wx', mode: 0o400 });
    await writeFile(join(directory, 'sum.mjs'), baseSource, { flag: 'wx', mode: 0o600 });
    const run = () => new Promise(resolve => execFile(process.execPath,
      ['--no-addons', '--disable-proto=throw', '--max-old-space-size=64', 'sum.test.mjs'],
      { cwd: directory, timeout: 5000, killSignal: 'SIGKILL', maxBuffer: 8192, encoding: 'utf8',
        env: { PATH: dirname(process.execPath), LANG: 'C', LC_ALL: 'C', NODE_DISABLE_COMPILE_CACHE: '1' } },
      (error, stdout, stderr) => resolve({status:error ? error.code : 0, stdout, stderr,
        incomplete:!!error && (typeof error.code!=='number' || error.killed || error.signal!==null)})));
    // Only the two literal, trusted fixture implementations above can reach Node.
    const baseline = await run();
    if (baseline.incomplete || baseline.status !== 1 || baseline.stdout !== '' || !baseline.stderr.includes('AssertionError [ERR_ASSERTION]')
      || !/actual: -1/.test(baseline.stderr) || !/expected: 5/.test(baseline.stderr)) throw Error('BASELINE_NOT_EXPECTED_FAILURE');
    const patchedSource = patch.slice(patch.lastIndexOf('\n+') + 2);
    if (patchedSource !== fixedSource) throw Error('PATCH_RESULT_MISMATCH');
    await writeFile(join(directory, 'sum.mjs'), patchedSource, { flag: 'w', mode: 0o600 });
    const modified = await run();
    if (modified.incomplete || modified.status !== 0 || modified.stdout !== '' || modified.stderr !== '') throw Error('MODIFIED_NOT_PASS');
    return Object.freeze({ schema: 'aios/github-patch-verification/test/v1', requestSha256, patchSha256: sha256(patch),
      patchBytes: Buffer.byteLength(patch), sourceSha256: sha256(fixedSource), testSha256: sha256(testSource),
      baseSourceSha256: sha256(baseSource), changedPaths: ['sum.mjs'], nodeVersion: process.version,
      baseline: { exitCode: 1, failure: 'ASSERTION_ERROR', timedOut: false }, modified: { exitCode: 0, timedOut: false },
      result: 'BYTES_AND_TESTS_VERIFIED', platformConclusionClaimed: false });
  } finally { await rm(directory, { recursive: true, force: false }); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    if (process.argv.length !== 4) throw Error('USAGE: verify-patch.mjs ABSOLUTE_PATCH REQUEST_SHA256');
    process.stdout.write(canonical(await verifyPatch(await readPatch(process.argv[2]), process.argv[3])) + '\n');
  } catch (e) { process.stderr.write('STOP: ' + String(e?.message ?? 'VERIFIER_FAILURE') + '\n'); process.exitCode = 1; }
}
