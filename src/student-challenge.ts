import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createRingChallenge } from './ring-challenge';
import { withReading } from './reading';

export const SINGLE_STARTER = `def adversary(oracle) -> int:
    signature = oracle.signature()
    # TODO: inspect only this verifier transcript, then guess signer 0 or 1.
    _ = signature
    return 0
`;

export const LINKED_STARTER = `def adversary(oracle) -> int:
    pair = oracle.pair()
    # TODO: return 0 for the same signing key or 1 for the other key.
    _ = pair
    return 0
`;

export const LINKED_SOLUTION = `def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]
    challenge = pair["challenge"]
    return 0 if reference["keyImageHex"] == challenge["keyImageHex"] else 1
`;

const jsSingle = `async function attack(oracle) {
  const signature = await oracle.signature();
  void signature;
  return 0;
}`;

const jsLinked = `async function attack(oracle) {
  const pair = await oracle.pair();
  return pair.reference.keyImageHex === pair.challenge.keyImageHex ? 0 : 1;
}`;

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'single',
    label: 'One signature: identify the signer',
    description: 'Receive one verified two-member LSAG transcript and guess which member signed it.',
    inputHint: 'Every trial samples a fresh two-member ring, a fair signer index, fresh signing randomness and a verified transcript.',
    apiHint: 'signature() returns the copied verifier fields once. Return exactly 0 or 1; no signer index crosses the oracle boundary.',
    metric: {
      kind: 'distinguishing',
      explanation: 'Success is the fraction of correct signer guesses; signed advantage is twice that rate minus one. The computational prediction is one half under the stated LSAG model.',
    },
    card: withReading('challenge', {
      construction: 'A fresh honest two-member LSAG transcript with no prover-only signer field',
      game: 'Guess the hidden signer index from the same copied fields an ordinary verifier receives.',
      budget: 'One signature() call. Malformed, repeated or post-close calls fail the trial closed.',
      predict: 'A constant guess succeeds exactly one half under the fair prior; LSAG signer ambiguity is a conditional computational claim, not a field-shape proof.',
    }),
    starter: jsSingle,
    python: {
      starter: SINGLE_STARTER,
      apiHint: 'def adversary(oracle) -> int calls signature() at most once and returns exact integer 0 or 1.',
    },
    worked: {
      source: jsSingle,
      pythonSource: SINGLE_STARTER,
      title: 'Use the fair-prior baseline',
      prediction: 'Success exactly one half and signed advantage zero in expectation.',
      explanation: 'The transcript contains no explicit signer field. The construction’s signer ambiguity is computational under its stated assumptions, so this exercise has no privileged transcript-only solution.',
    },
    createGame: () => createRingChallenge('single'),
  },
  {
    id: 'linked',
    label: 'Two signatures: test linkability',
    description: 'Receive a reference signature and a comparison signature, then decide whether the same key signed both.',
    inputHint: 'Every trial samples a fresh two-member ring, a fair same-or-other class and fresh signing randomness. Both transcripts verify before exposure.',
    apiHint: 'pair() returns reference and challenge verifier transcripts once. Return 0 for the same signing key or 1 for the other key.',
    metric: {
      kind: 'distinguishing',
      explanation: 'Success is the fraction of correct same-or-other decisions; key-image equality gives exact success, so signed advantage is one.',
    },
    card: withReading('challenge', {
      construction: 'Two verified LSAG transcripts over one fresh two-member ring',
      game: 'Return whether the comparison signature uses the reference signer or the other ring member.',
      budget: 'One pair() call. Malformed, repeated or post-close calls fail the trial closed.',
      predict: 'The per-key images are equal exactly for the same signer in this generated game, so the known program succeeds on every valid trial.',
    }),
    starter: jsLinked,
    python: {
      starter: LINKED_STARTER,
      apiHint: 'def adversary(oracle) -> int calls pair() at most once and returns 0 for equal key images or 1 for different key images.',
    },
    worked: {
      source: jsLinked,
      pythonSource: LINKED_SOLUTION,
      title: 'Compare the per-key images',
      prediction: 'Success exactly 1 and signed advantage 1 for every valid generated trial.',
      explanation: 'Fresh signing randomness changes the challenge and response scalars, but the same secret and public key reproduce the same per-key image.',
    },
    createGame: () => createRingChallenge('linked'),
  },
];

export function mountRingChallenge(panel: HTMLElement): { dispose(): void } {
  const section = document.createElement('section');
  section.id = 'challenge';
  section.className = 'student-workspace';
  section.setAttribute('aria-label', 'Challenge');
  panel.append(section);
  return mountStudentWorkspace(section, {
    exercises,
    kind: 'Distinguish',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Measure the boundary between one-signature signer ambiguity and exact cross-signature linkability.',
    intro: 'A single verifier transcript is designed to hide which ring member signed. A second signature changes the question: the stable key image reveals whether the same secret was used again. Run both games to see privacy within one ring proof and linkability across repeated use as separate measured properties.',
    rules: 'Every trial samples a fair hidden class and fresh signing state. Only verified, copied verifier fields cross the boundary. Invalid input, repeated calls, exceptions and timeouts fail closed.',
    worlds: [
      { label: 'b = 0', title: 'Member zero / same key', description: 'The single transcript uses member zero, or the comparison signature reuses the reference signer.' },
      { label: 'b = 1', title: 'Member one / other key', description: 'The single transcript uses member one, or the comparison signature uses the other ring member.' },
    ],
    runtimeHint: 'Each browser trial generates real Ed25519 keys and LSAG transcripts, then verifies every transcript before Python sees a copied view. Python runs in a dedicated worker with an external deadline.',
    traceHint: 'The transcript records only the public query and copied verifier fields. It never exports private keys or the prover-only signer index.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 500,
    pythonKit: { href: 'ring-sign-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ring-sign-linkability-experiment.json',
  });
}
