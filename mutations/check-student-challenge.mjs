/** Tier A Ring Sign Challenge mutations; runs only in a temporary copy. */
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'ring-sign-challenge-mutations-'));
const challenge = 'src/ring-challenge.ts';
const ring = 'src/ring.ts';
const tests = ['src/ring-challenge.test.ts'];
const files = [challenge, ring];
const digest = (value) => createHash('sha256').update(value).digest('hex');
const originals = Object.fromEntries(files.map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'))
  .packages['node_modules/crypto-lab-hidden-bit'];

const owners = {
  'inverted scorer': 'links the same key image exactly and separates the other signer',
  'fixed hidden bit': 'samples the fair bit for fresh verified production transcripts',
  'reversed single signer': 'samples the fair bit for fresh verified production transcripts',
  'reversed linked signer': 'samples the fair bit for fresh verified production transcripts',
  'reference signed by member one': 'samples the fair bit for fresh verified production transcripts',
  'three-member challenge ring': 'samples the fair bit for fresh verified production transcripts',
  'unverified transcript accepted': 'rejects fixtures that are invalid or contradict the linked class',
  'reversed fixture link class': 'links the same key image exactly and separates the other signer',
  'reversed generated link check': 'samples the fair bit for fresh verified production transcripts',
  'signer field exposed': 'gives a constant single-transcript guess exact half success under the paired fair prior',
  'public argument accepted': 'allows one no-argument query and makes argument and budget failures sticky',
  'second query permitted': 'allows one no-argument query and makes argument and budget failures sticky',
  'forgotten sticky failure': 'allows one no-argument query and makes argument and budget failures sticky',
  'game remains open after scoring': 'accepts only exact integer bits, rejects booleans, and closes after scoring',
  'invalid answer accepted': 'accepts only exact integer bits, rejects booleans, and closes after scoring',
  'randomized key image': 'samples the fair bit for fresh verified production transcripts',
  'wrong signer named in the result': 'states every result text and transcript line that the kit also uses',
  'loss titled as a win': 'states every result text and transcript line that the kit also uses',
  'null argument refused': 'counts null and an empty list as no argument, as the kit does',
  'ring reused across games': 'draws a fresh ring and fresh signing randomness for every game',
};

/** [name, [[file, before, after], ...]] */
const mutations = [
  ['inverted scorer', [[challenge, 'const won = guess === bit;', 'const won = guess !== bit;']]],
  ['fixed hidden bit', [[challenge, "return (bytes[0]! & 1) as 0 | 1;", 'return 0;']]],
  ['reversed single signer', [[challenge, '  return bit;\n}', '  return bit === 0 ? 1 : 0;\n}']]],
  ['reversed linked signer', [[challenge, '  return bit === 0 ? 0 : 1;\n}', '  return bit === 0 ? 1 : 0;\n}']]],
  ['reference signed by member one', [[challenge,
    "const referenceSignature = await signLsag('challenge: reference spend', members, 0);",
    "const referenceSignature = await signLsag('challenge: reference spend', members, 1);",
  ]]],
  ['three-member challenge ring', [[challenge, 'const members = await generateRingMembers(2);', 'const members = await generateRingMembers(3);']]],
  ['unverified transcript accepted', [[challenge,
    'if (!(await verifyLsag(view.message, verifierInput(view)))) {',
    'if (false && !(await verifyLsag(view.message, verifierInput(view)))) {',
  ]]],
  ['reversed fixture link class', [[challenge,
    'if (equal !== (bit === 0)) throw',
    'if (equal === (bit === 0)) throw',
  ]]],
  ['reversed generated link check', [[challenge,
    'if (generatedEqual !== (bit === 0)) throw',
    'if (generatedEqual === (bit === 0)) throw',
  ]]],
  ['signer field exposed', [[challenge,
    '    message: view.message,\n  };',
    '    message: view.message,\n    signerIndex: 0,\n  };',
  ]]],
  ['public argument accepted', [[challenge,
    'if (!noArgument(raw)) fail',
    'if (false && !noArgument(raw)) fail',
  ]]],
  ['second query permitted', [[challenge, 'if (calls >= 1) fail', 'if (calls >= 2) fail']]],
  ['forgotten sticky failure', [[challenge, 'if (failure) throw failure;', 'if (false) throw failure;']]],
  ['game remains open after scoring', [[challenge, '      closed = true;\n      const won', '      closed = false;\n      const won']]],
  ['invalid answer accepted', [
    [challenge, 'if (raw !== 0 && raw !== 1) return fail', 'if (raw !== 0 && raw !== 1 && raw !== 2) return fail'],
    [challenge, '    return raw;\n  };', '    return raw as 0 | 1;\n  };'],
  ]],
  ['randomized key image', [[ring,
    'return hp.multiply(secretScalar);',
    'return hp.multiply(secretScalar + randomScalar());',
  ]]],
  ['wrong signer named in the result', [[challenge,
    "${bit === 0 ? 'M1' : 'M2'} (b = ${bit}).",
    "${bit === 0 ? 'M2' : 'M1'} (b = ${bit}).",
  ]]],
  ['loss titled as a win', [[challenge, "title: won ? 'Correct guess' : 'Wrong guess',", "title: 'Correct guess',"]]],
  ['null argument refused', [[challenge, 'return raw === undefined || raw === null ||', 'return raw === undefined ||']]],
  ['ring reused across games', [[challenge,
    'const members = await generateRingMembers(2);',
    'const members = await ((globalThis as unknown as { ringCache?: ReturnType<typeof generateRingMembers> }).ringCache ??= generateRingMembers(2));',
  ]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  sourceSha256: Object.fromEntries(Object.entries(originals).map(([file, value]) => [file, digest(value)])),
  testsSha256: Object.fromEntries(tests.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 300_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  }
}

function productionBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const candidates = readdirSync(assets)
    .filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name))
    .map((name) => join(assets, name))
    .filter((file) => statSync(file).isFile());
  if (candidates.length !== 1) throw new Error(`Expected one index bundle; found ${candidates.length}.`);
  return { file: candidates[0].slice(temporary.length + 1), sha256: digest(readFileSync(candidates[0])) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(
    process.execPath,
    [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...tests, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'],
    { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024 },
  );
  if (result.error) throw result.error;
  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((entry) => entry.status === 'failed')
    .map((entry) => ({ name: entry.fullName, messages: entry.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restore = () => {
  for (const [file, value] of Object.entries(originals)) writeFileSync(join(temporary, file), value);
};
const skip = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (source) => !skip.has(source.slice(root.length + 1).split(/[\\/]/)[0]),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baselineBundle = productionBundle();
  evidence.baselineBundle = baselineBundle;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass first.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);

  for (const [name, edits] of mutations) {
    restore();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === baselineBundle.sha256) throw new Error(`Mutation ${name} did not move the bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((entry) => entry.name.endsWith(owners[name]));
    if (!owner) {
      throw new Error(`Mutation ${name} did not fail ${owners[name]}; failures: ${result.failedAssertions.map((entry) => entry.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((message) => message.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((entry) => entry !== owner).map((entry) => entry.name),
      buildPassed: true,
      baselineBundleSha256: baselineBundle.sha256,
      mutatedBundleSha256: mutatedBundle.sha256,
      mutatedSourceSha256: Object.fromEntries([...new Set(edits.map(([file]) => file))]
        .map((file) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }

  restore();
  requireBuild('Restoration');
  const restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restoredBundle = restoredBundle;
  evidence.restoredBundleMatchesBaseline = restoredBundle.sha256 === baselineBundle.sha256;
  evidence.restored = restored.code === 0
    && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundleMatchesBaseline
    && Object.entries(originals).every(([file, value]) =>
      digest(readFileSync(join(temporary, file), 'utf8')) === digest(value)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(value));
  if (!evidence.restored) throw new Error('Restored source, bundle or tests did not return to baseline.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} Ring Sign Challenge conditions were killed; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  rmSync(temporary, { recursive: true, force: true });
}
