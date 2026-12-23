import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createRingChallenge } from './ring-challenge';
import { withReading } from './reading';

// The take-home kit has the same files: python/starters/<exercise>.py and
// python/solutions/<exercise>.py. A unit test keeps the two copies equal.
export const SINGLE_STARTER = `def adversary(oracle) -> int:
    signature = oracle.signature()
    # signature is a dict with what a verifier sees:
    #   ring          the two members M1 and M2, each with "id" and "publicKeyHex"
    #   c0Hex         the start value of the challenge chain
    #   responsesHex  one response for each member, in ring order
    #   keyImageHex   the key image of the signer's key
    #   message       the signed text
    # TODO: decide who signed. Return 0 for M1 or 1 for M2.
    return 0
`;

export const SINGLE_SOLUTION = `def adversary(oracle) -> int:
    signature = oracle.signature()
    # No field names the signer, and both responses look like random numbers.
    # To test whether keyImageHex belongs to M1's key or to M2's key, a program
    # would have to solve the decisional Diffie-Hellman (DDH) problem on this
    # curve, which is believed to be hard. So no known program beats a guess.
    _ = signature
    return 0
`;

export const LINKED_STARTER = `def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]  # signed by M1
    challenge = pair["challenge"]  # signed by M1 (b = 0) or by M2 (b = 1)
    # Each one is a dict with what a verifier sees:
    # ring, c0Hex, responsesHex, keyImageHex and message.
    # TODO: return 0 if the same key signed both, or 1 if M2 signed challenge.
    return 0
`;

export const LINKED_SOLUTION = `def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]
    challenge = pair["challenge"]
    # The key image I = x * Hp(P) depends only on the signer's key pair.
    # A new message and new random numbers change c0 and the responses, not I.
    # Same key image: the same key signed both (b = 0). Different: M2 signed (b = 1).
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

const SUCCESS = 'Success rate is the share of games in which your answer equals the hidden bit b. Signed advantage is 2 × success rate − 1: 0 means no better than a coin, 1 means always right.';

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'single',
    label: 'One signature: who signed?',
    description: 'You get one valid ring signature from a ring of two members. Guess which member signed it.',
    inputHint: 'Every game makes a new ring with fresh keys, flips a fair coin for the signer and uses fresh random numbers in the signature. The lab verifies the signature before your program gets it.',
    apiHint: 'oracle.signature() returns one signature as a dict with ring, c0Hex, responsesHex, keyImageHex and message. Call it once, with no argument. Return 0 for M1 or 1 for M2.',
    metric: { kind: 'distinguishing', explanation: SUCCESS },
    card: withReading('challenge', {
      construction: 'One LSAG ring signature, made by M1 or M2, as in Exhibit 1. You get what a verifier gets: the signer index is not in it.',
      game: 'A fair coin picks b. M1 signs if b = 0, and M2 signs if b = 1. Your program returns its guess for b.',
      budget: 'One call to signature(), with no argument.',
      predict: 'Does any field of the signature show which member signed? What success rate do you expect from your best program?',
    }),
    starter: jsSingle,
    python: {
      starter: SINGLE_STARTER,
      apiHint: 'def adversary(oracle) -> int: call oracle.signature() once and return 0 (M1 signed) or 1 (M2 signed).',
    },
    worked: {
      source: jsSingle,
      pythonSource: SINGLE_SOLUTION,
      title: 'Best known program: a guess',
      prediction: 'Success rate near 50% and signed advantage near 0. No known program does better.',
      explanation: 'The signer computes one response with the secret key, but it looks like a random number, like the other response. The key image comes from the signer’s key, but to test whose key it comes from you would have to solve the decisional Diffie–Hellman (DDH) problem on this curve. LSAG’s signer-ambiguity proof rests on this: it holds if DDH is hard and the hash functions behave like random functions. So a fixed guess is as good as any known program.',
    },
    createGame: () => createRingChallenge('single'),
  },
  {
    id: 'linked',
    label: 'Two signatures: same key?',
    description: 'You get two valid ring signatures over the same ring of two members. M1 made the first one. Decide whether M1 also made the second one, or M2 did.',
    inputHint: 'Every game makes a new ring with fresh keys, flips a fair coin for the second signer and uses fresh random numbers in each signature. The lab verifies both signatures before your program gets them.',
    apiHint: 'oracle.pair() returns a dict with two signatures: pair["reference"] and pair["challenge"]. Call it once, with no argument. Return 0 if the same key signed both, or 1 if M2 signed pair["challenge"].',
    metric: { kind: 'distinguishing', explanation: SUCCESS },
    card: withReading('challenge', {
      construction: 'Two LSAG ring signatures on different messages, over one ring of two members. M1 signs pair["reference"]. M1 or M2 signs pair["challenge"].',
      game: 'A fair coin picks b. If b = 0, M1 signs pair["challenge"] too. If b = 1, M2 signs it. Your program returns its guess for b.',
      budget: 'One call to pair(), with no argument.',
      predict: 'Which field stays the same when one key signs twice, even with a new message and new random numbers? What success rate can a program reach with it?',
    }),
    starter: jsLinked,
    python: {
      starter: LINKED_STARTER,
      apiHint: 'def adversary(oracle) -> int: call oracle.pair() once and return 0 (the same key signed both) or 1 (M2 signed pair["challenge"]).',
    },
    worked: {
      source: jsLinked,
      pythonSource: LINKED_SOLUTION,
      title: 'Compare the key images',
      prediction: 'Success rate 100% and signed advantage 1 in every batch.',
      explanation: 'The key image I = x·Hp(P) depends only on the signer’s secret key x and public key P. A new message and new random numbers change c0 and the responses, but not I. So the same key gives the same key image, and M2’s key gives a different one. This is how the ledger in Exhibit 2 finds a second spend. One signature still does not show who signed; two signatures show whether the same key signed twice.',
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
    goal: 'Find out what one ring signature hides and what two signatures show.',
    intro: 'In Exhibit 1, what a verifier sees of a signature does not name the signer. Exhibit 2 showed that a ledger can still find a second spend by the same key. Here you test both claims with your own Python program. In the first exercise you get one signature and guess who signed it. In the second you get two signatures and decide whether the same secret key made both.',
    rules: 'Every game makes a new ring of two members, M1 and M2, with fresh keys, and picks a hidden bit b with a fair coin. Your program may call the oracle once, with no argument, and must return 0 or 1. A second call, an argument, an error in your program or more than 4 seconds stops the run with an error; that game is not counted as a loss.',
    worlds: [
      { label: 'b = 0', title: 'M1 signed / same key', description: 'One signature: M1, the first ring member, signed it. Two signatures: M1 signed both.' },
      { label: 'b = 1', title: 'M2 signed / other key', description: 'One signature: M2, the second ring member, signed it. Two signatures: M1 signed pair["reference"] and M2 signed pair["challenge"].' },
    ],
    runtimeHint: 'Every game makes real Ed25519 keys and LSAG signatures in your browser and verifies every signature before your program sees it. Your Python program runs in a separate sandbox, with a limit of 4 seconds per game.',
    traceHint: 'The last game shows your oracle call and the result, including the hidden bit b. It never shows a private key.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 500,
    pythonKit: { href: 'ring-sign-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ring-sign-linkability-experiment.json',
  });
}
