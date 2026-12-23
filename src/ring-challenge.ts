import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import {
  generateRingMembers,
  signLsag,
  toVerifierView,
  verifyLsag,
  type LsagSignature,
  type VerifierView,
} from './ring';

export type RingChallengeMode = 'single' | 'linked';

export interface RingChallengePlatform {
  randomBytes(length: number): Uint8Array;
}

export interface RingChallengeFixture {
  bit: 0 | 1;
  single?: VerifierView;
  reference?: VerifierView;
  challenge?: VerifierView;
}

const webPlatform: RingChallengePlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
};

function freshBit(platform: RingChallengePlatform): 0 | 1 {
  const bytes = platform.randomBytes(1);
  if (!(bytes instanceof Uint8Array) || bytes.length !== 1) {
    throw new Error('Random source returned an invalid byte string.');
  }
  return (bytes[0]! & 1) as 0 | 1;
}

export function singleSignerForBit(bit: 0 | 1): 0 | 1 {
  return bit;
}

export function linkedSignerForBit(bit: 0 | 1): 0 | 1 {
  return bit === 0 ? 0 : 1;
}

/** The sentence shown under the result of a game; the kit's labkit/game.py writes the same. */
export function resultDetail(mode: RingChallengeMode, guess: 0 | 1, bit: 0 | 1): string {
  if (mode === 'single') return `Your guess was ${guess}; the hidden signer was ${bit === 0 ? 'M1' : 'M2'} (b = ${bit}).`;
  return `Your guess was ${guess}; pair["challenge"] was signed by ${bit === 0 ? 'M1, the same key as pair["reference"]' : 'M2, the other key'} (b = ${bit}).`;
}

function noArgument(raw: unknown): boolean {
  return raw === undefined || raw === null || (Array.isArray(raw) && raw.length === 0);
}

function copyView(view: VerifierView): Record<string, WireValue> {
  return {
    ring: view.ring.map((member) => ({ id: member.id, publicKeyHex: member.publicKeyHex })),
    c0Hex: view.c0Hex,
    responsesHex: [...view.responsesHex],
    keyImageHex: view.keyImageHex,
    message: view.message,
  };
}

function verifierInput(view: VerifierView): LsagSignature {
  // verifyLsag never reads signerIndex; this sentinel exists only because the
  // prover-side TypeScript type includes the field the verifier view removes.
  return { ...view, signerIndex: 0 };
}

async function requireVerified(view: VerifierView): Promise<void> {
  if (!(await verifyLsag(view.message, verifierInput(view)))) {
    throw new Error('Challenge generation produced an invalid LSAG transcript.');
  }
}

export async function createRingChallenge(
  mode: RingChallengeMode,
  fixture?: RingChallengeFixture,
  platform: RingChallengePlatform = webPlatform,
): Promise<StudentGame<0 | 1>> {
  const bit = fixture?.bit ?? freshBit(platform);
  let single: VerifierView | undefined;
  let reference: VerifierView | undefined;
  let challenge: VerifierView | undefined;

  if (fixture) {
    if (mode === 'single') {
      if (!fixture.single) throw new Error('Single-transcript fixture is missing its signature.');
      single = fixture.single;
      await requireVerified(single);
    } else {
      if (!fixture.reference || !fixture.challenge) throw new Error('Linked fixture is missing a signature.');
      reference = fixture.reference;
      challenge = fixture.challenge;
      await requireVerified(reference);
      await requireVerified(challenge);
      const equal = reference.keyImageHex === challenge.keyImageHex;
      if (equal !== (bit === 0)) throw new Error('Linked fixture does not match its hidden class.');
    }
  } else {
    const members = await generateRingMembers(2);
    if (mode === 'single') {
      const signature = await signLsag('challenge: single transcript', members, singleSignerForBit(bit));
      single = toVerifierView(signature);
      await requireVerified(single);
    } else {
      const referenceSignature = await signLsag('challenge: reference spend', members, 0);
      const challengeSignature = await signLsag('challenge: comparison spend', members, linkedSignerForBit(bit));
      reference = toVerifierView(referenceSignature);
      challenge = toVerifierView(challengeSignature);
      await requireVerified(reference);
      await requireVerified(challenge);
      const generatedEqual = reference.keyImageHex === challenge.keyImageHex;
      if (generatedEqual !== (bit === 0)) throw new Error('Generated signatures do not match the hidden link class.');
    }
  }

  const transcript: StudentQuery[] = [];
  let calls = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const takeCall = (raw: unknown, method: string): void => {
    checkOpen();
    if (!noArgument(raw)) fail(new TypeError(`${method} takes no argument.`));
    if (calls >= 1) fail(new RangeError(`${method} may be called once.`));
    calls += 1;
  };
  const parseResult = (raw: unknown): 0 | 1 => {
    checkOpen();
    if (raw !== 0 && raw !== 1) return fail(new TypeError('Return exactly integer 0 or 1.'));
    return raw;
  };

  const oracles: Record<string, (raw: unknown) => Promise<WireValue>> = {};
  if (mode === 'single') {
    oracles.signature = async (raw: unknown): Promise<WireValue> => {
      takeCall(raw, 'signature');
      transcript.push({ method: 'signature', input: 'none', output: 'one verified signature (ring of 2)' });
      return copyView(single!);
    };
  } else {
    oracles.pair = async (raw: unknown): Promise<WireValue> => {
      takeCall(raw, 'pair');
      transcript.push({ method: 'pair', input: 'none', output: 'two verified signatures (ring of 2)' });
      return { reference: copyView(reference!), challenge: copyView(challenge!) };
    };
  }

  return {
    oracles: Object.freeze(oracles),
    parseResult,
    finish: (answer: 0 | 1) => {
      const guess = parseResult(answer);
      closed = true;
      const won = guess === bit;
      return {
        won,
        title: won ? 'Correct guess' : 'Wrong guess',
        detail: resultDetail(mode, guess, bit),
        queries: transcript.map((entry) => ({ ...entry })),
        distinguishing: { bit, guess },
        record: { construction: 'two-member LSAG', mode },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
