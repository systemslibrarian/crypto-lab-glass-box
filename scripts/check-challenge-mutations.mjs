/** Tier-A Challenge mutations. Every acceptance-condition mutant must change
 * the production artifact and fail its named owning unit assertion. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'glass-box-challenge-mutations-'));
const sourceFile = 'src/challenge/dca-recovery.ts';
const testFile = 'src/challenge/dca-recovery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const contractOwner = 'pins the 256-trace budget, fresh encodings and exact 16-byte answer schema';
const evidenceOwner = 'checks exact equality and two withheld AES pairs independently';
const recoveryOwner = 'accepts difference-of-means recovery and rejects a fixed control';
const schemaOwner = 'enforces the info and trace budgets with strict call schemas';
const fixtureOwner = 'reproduces the independent first-round fixture with the lab\'s own table functions';
const disclosureOwner = 'info() discloses exactly the budget, the chosen bits and the S-box, never the key';
const freshnessOwner = 'draws a fresh key and fresh encodings for every game';
const tableBitOwner = 'each trace bit is the chosen output bit of that key byte\'s first-round Type II table';
const typeOwner = 'accepts and refuses the same plaintexts and answers as the kit, in the same words';
const infoOwner = 'allows one info() call with no argument and names a second call';
const explanationOwner = 'explains every outcome in the words the kit prints';

const mutations = [
  ['trace budget reduced', 'export const TRACE_BUDGET = 256;', 'export const TRACE_BUDGET = 255;', contractOwner],
  ['AES key width reduced', 'export const AES_KEY_BYTES = 16;', 'export const AES_KEY_BYTES = 15;', contractOwner],
  ['withheld pair count reduced', 'export const VERIFICATION_PAIRS = 2;', 'export const VERIFICATION_PAIRS = 1;', contractOwner],
  ['target margin floor removed', 'export const MIN_TARGET_MARGIN = 1 / 256;', 'export const MIN_TARGET_MARGIN = 0;', contractOwner],
  [
    'valid trace length rejected instead of invalid length',
    'if (plaintext.length !== AES_KEY_BYTES) {',
    'if (plaintext.length === AES_KEY_BYTES) {',
    schemaOwner,
  ],
  [
    'selected trace bit erased',
    'return (trace[byte >>> 3]! >>> (byte & 7)) & 1;',
    'return (trace[byte >>> 3]! >>> (byte & 7)) & 0;',
    recoveryOwner,
  ],
  [
    'extra recovery row accepted',
    'if (rows.length !== TRACE_BUDGET) throw new Error(`DCA needs exactly ${TRACE_BUDGET} chosen-plaintext traces.`);',
    'if (rows.length < TRACE_BUDGET) throw new Error(`DCA needs exactly ${TRACE_BUDGET} chosen-plaintext traces.`);',
    recoveryOwner,
  ],
  [
    'lowest score selected',
    'if (score > winnerScore) {',
    'if (score < winnerScore) {',
    recoveryOwner,
  ],
  [
    'exact key byte comparison inverted',
    'byte === instance.key[index]',
    'byte !== instance.key[index]',
    evidenceOwner,
  ],
  [
    'one withheld AES pair skipped',
    'pair < VERIFICATION_PAIRS && answer.length === AES_KEY_BYTES',
    'pair < VERIFICATION_PAIRS - 1 && answer.length === AES_KEY_BYTES',
    evidenceOwner,
  ],
  [
    'valid target margin inverted',
    'score - instance.plan.runners[index]! >= MIN_TARGET_MARGIN',
    'score - instance.plan.runners[index]! < MIN_TARGET_MARGIN',
    evidenceOwner,
  ],
  [
    'exact-key condition removed from win',
    'const won = exact && pairMatches === VERIFICATION_PAIRS && targetValid;',
    'const won = pairMatches === VERIFICATION_PAIRS && targetValid;',
    evidenceOwner,
  ],
  [
    'withheld-pair condition removed from win',
    'const won = exact && pairMatches === VERIFICATION_PAIRS && targetValid;',
    'const won = exact && targetValid;',
    evidenceOwner,
  ],
  [
    'target-validity condition removed from win',
    'const won = exact && pairMatches === VERIFICATION_PAIRS && targetValid;',
    'const won = exact && pairMatches === VERIFICATION_PAIRS;',
    evidenceOwner,
  ],
  [
    'short result accepted',
    "'recover(oracle) result', { exact: AES_KEY_BYTES });",
    "'recover(oracle) result', { min: 1, max: AES_KEY_BYTES });",
    contractOwner,
  ],
  [
    'fixed key instead of a fresh one',
    'const key = options.key?.slice() ?? systemRng().bytes(AES_KEY_BYTES);',
    'const key = options.key?.slice() ?? new Uint8Array(AES_KEY_BYTES);',
    freshnessOwner,
  ],
  [
    'encodings from a fixed seed',
    '      ? systemRng()\n      : seededRng(`${options.encodingSeed}:eligible:${attempt}`);',
    '      ? seededRng(`fixed:${attempt}`)\n      : seededRng(`${options.encodingSeed}:eligible:${attempt}`);',
    freshnessOwner,
  ],
  [
    'info discloses the key',
    '    sbox: SBOX.slice(),',
    '    sbox: Uint8Array.from([...SBOX, ...key]),',
    disclosureOwner,
  ],
  [
    'info names the wrong S-box bits',
    '    prediction_bits: plan.predictionBits.slice(),',
    '    prediction_bits: plan.predictionBits.map((bit) => (bit + 1) & 7),',
    disclosureOwner,
  ],
  [
    'second info call allowed',
    'export const INFO_CALLS = 1;',
    'export const INFO_CALLS = 2;',
    infoOwner,
  ],
  [
    'info argument accepted',
    "if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');",
    "if (false && !noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');",
    infoOwner,
  ],
  [
    'list refused as plaintext or answer',
    '  if (!(value instanceof Uint8Array) && !Array.isArray(value)) {',
    '  if (!(value instanceof Uint8Array)) {',
    typeOwner,
  ],
  [
    'trace reads a different table bit than the one chosen',
    '    samples[byte] = column * 448 + row * 32 + bestOutputBit;',
    '    samples[byte] = column * 448 + row * 32 + ((bestOutputBit + 1) & 31);',
    tableBitOwner,
  ],
  [
    'bits chosen for a wrong key byte',
    '        const correct = scores[key[byte]!]!;',
    '        const correct = scores[key[byte]! ^ 1]!;',
    fixtureOwner,
  ],
  [
    'traces used misreported',
    'as the white-box program does. Traces used: ${tracesUsed} of ${TRACE_BUDGET}.',
    'as the white-box program does. Traces used: ${Math.max(tracesUsed, TRACE_BUDGET)} of ${TRACE_BUDGET}.',
    explanationOwner,
  ],
  [
    'wrong-key explanation dropped',
    'if (!result.exact) {',
    'if (!result.exact && result.pairMatches !== 0) {',
    explanationOwner,
  ],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) {
    throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
// A mutant is judged by its owning test alone, so no other test can kill it by accident.
const test = (owner) => run('npx', [
  'vitest', 'run', testFile, '--testTimeout=20000',
  ...(owner ? ['-t', owner.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')] : []),
]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  expectedMutationCount: mutations.length,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const baselineTest = test();
  if (baselineTest.status !== 0) {
    throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  }
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) {
      throw new Error(`${name}: mutation anchor must occur exactly once`);
    }
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test(owner);
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) {
    throw new Error('restoration did not return the exact source, artifact and passing test');
  }
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(
    join(root, 'mutation-evidence-challenge.json'),
    `${JSON.stringify(evidence, null, 2)}\n`,
  );
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
