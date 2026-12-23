import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { verifyLsag, type LsagSignature, type VerifierView } from './ring';
import {
  createRingChallenge,
  linkedSignerForBit,
  singleSignerForBit,
  type RingChallengeFixture,
  type RingChallengePlatform,
} from './ring-challenge';
import { LINKED_SOLUTION, LINKED_STARTER, SINGLE_SOLUTION, SINGLE_STARTER } from './student-challenge';

interface Fixtures {
  schema: number;
  single_0: VerifierView;
  single_1: VerifierView;
  reference: VerifierView;
  linked_same: VerifierView;
  linked_different: VerifierView;
}

const fixtures = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as Fixtures;

interface Messages {
  methods: Record<'single' | 'linked', string[]>;
  answer: string;
  closed: string;
  noArgument: Record<string, string>;
  once: Record<string, string>;
  titles: { won: string; lost: string };
  queries: Record<string, { method: string; input: string; output: string }>;
  details: Record<'single' | 'linked', Record<string, string>>;
}

/** The texts the kit's tests check too (python/tests/test_kit.py). */
const messages = JSON.parse(readFileSync('python/fixtures/messages.json', 'utf8')) as Messages;
const kitSignature = JSON.parse(readFileSync('python/fixtures/kit-signature.json', 'utf8')) as { signature: VerifierView };
const asSignature = (view: VerifierView): LsagSignature => ({ ...view, signerIndex: 0 });
const call = async (game: Awaited<ReturnType<typeof createRingChallenge>>, method: string, raw?: unknown) =>
  game.oracles[method]!(raw);

function fixture(mode: 'single' | 'linked', bit: 0 | 1): RingChallengeFixture {
  return mode === 'single'
    ? { bit, single: fixtures[`single_${bit}`] }
    : { bit, reference: fixtures.reference, challenge: bit === 0 ? fixtures.linked_same : fixtures.linked_different };
}

describe('Ring Sign Challenge fixtures', () => {
  it('pins five independently verified LSAG verifier views with no signer field', async () => {
    expect(fixtures.schema).toBe(1);
    for (const view of [fixtures.single_0, fixtures.single_1, fixtures.reference, fixtures.linked_same, fixtures.linked_different]) {
      expect(Object.keys(view).sort()).toEqual(['c0Hex', 'keyImageHex', 'message', 'responsesHex', 'ring']);
      await expect(verifyLsag(view.message, asSignature(view))).resolves.toBe(true);
    }
  });

  it('links the same key image exactly and separates the other signer', async () => {
    for (const bit of [0, 1] as const) {
      const game = await createRingChallenge('linked', fixture('linked', bit));
      const pair = await call(game, 'pair', []) as { reference: VerifierView; challenge: VerifierView };
      const answer = pair.reference.keyImageHex === pair.challenge.keyImageHex ? 0 : 1;
      expect(answer).toBe(bit);
      expect((await game.finish(answer)).won).toBe(true);
    }
  });

  it('gives a constant single-transcript guess exact half success under the paired fair prior', async () => {
    let wins = 0;
    for (const bit of [0, 1] as const) {
      const game = await createRingChallenge('single', fixture('single', bit));
      const view = await call(game, 'signature', undefined) as Record<string, unknown>;
      expect(Object.keys(view).sort()).toEqual(['c0Hex', 'keyImageHex', 'message', 'responsesHex', 'ring']);
      wins += Number((await game.finish(0)).won);
    }
    expect(wins).toBe(1);
  });

  it('samples the fair bit for fresh verified production transcripts', async () => {
    expect([singleSignerForBit(0), singleSignerForBit(1)]).toEqual([0, 1]);
    expect([linkedSignerForBit(0), linkedSignerForBit(1)]).toEqual([0, 1]);
    for (const bit of [0, 1] as const) {
      const platform: RingChallengePlatform = { randomBytes: () => new Uint8Array([bit]) };
      const single = await createRingChallenge('single', undefined, platform);
      const view = await call(single, 'signature', []) as Record<string, unknown>;
      expect(view).not.toHaveProperty('signerIndex');
      expect(view.ring).toHaveLength(2);
      expect(Object.keys(single.oracles)).toEqual(['signature']);
      expect((await single.finish(bit)).won).toBe(true);

      const linked = await createRingChallenge('linked', undefined, platform);
      const pair = await call(linked, 'pair', []) as { reference: VerifierView; challenge: VerifierView };
      expect(pair.reference.ring).toHaveLength(2);
      expect(pair.challenge.ring).toHaveLength(2);
      expect(Object.keys(linked.oracles)).toEqual(['pair']);
      expect(pair.reference.keyImageHex === pair.challenge.keyImageHex).toBe(bit === 0);
      expect((await linked.finish(bit)).won).toBe(true);
    }
  });
});

describe('Ring Sign Challenge contract', () => {
  it('allows one no-argument query and makes argument and budget failures sticky', async () => {
    const malformed = await createRingChallenge('single', fixture('single', 0));
    await expect(call(malformed, 'signature', 'unexpected')).rejects.toThrow('takes no argument');
    await expect(call(malformed, 'signature', [])).rejects.toThrow('takes no argument');

    const repeated = await createRingChallenge('linked', fixture('linked', 0));
    await call(repeated, 'pair', []);
    await expect(call(repeated, 'pair', [])).rejects.toThrow('may be called once');
    expect(() => repeated.finish(0)).toThrow('may be called once');
  });

  it('accepts only exact integer bits, rejects booleans, and closes after scoring', async () => {
    for (const bad of [true, false, -1, 2, '0', null]) {
      const game = await createRingChallenge('single', fixture('single', 0));
      expect(() => game.parseResult(bad)).toThrow('Return exactly integer 0 or 1');
    }
    const game = await createRingChallenge('single', fixture('single', 0));
    await game.finish(0);
    await expect(call(game, 'signature', [])).rejects.toThrow('already closed');
  });

  it('rejects fixtures that are invalid or contradict the linked class', async () => {
    const invalid = { ...fixtures.reference, c0Hex: `f${fixtures.reference.c0Hex.slice(1)}` };
    await expect(createRingChallenge('single', { bit: 0, single: invalid })).rejects.toThrow('invalid LSAG transcript');
    await expect(createRingChallenge('linked', {
      bit: 1,
      reference: fixtures.reference,
      challenge: fixtures.linked_same,
    })).rejects.toThrow('does not match its hidden class');
  });
});

describe('Ring Sign Challenge texts, freshness and the kit', () => {
  it('states every result text and transcript line that the kit also uses', async () => {
    for (const mode of ['single', 'linked'] as const) {
      const method = mode === 'single' ? 'signature' : 'pair';
      for (const bit of [0, 1] as const) {
        for (const guess of [0, 1] as const) {
          const game = await createRingChallenge(mode, fixture(mode, bit));
          expect(Object.keys(game.oracles)).toEqual(messages.methods[mode]);
          await call(game, method, []);
          const outcome = await game.finish(guess);
          expect(outcome.won).toBe(guess === bit);
          expect(outcome.title).toBe(guess === bit ? messages.titles.won : messages.titles.lost);
          expect(outcome.detail).toBe(messages.details[mode][`guess ${guess}, b = ${bit}`]);
          expect(outcome.queries).toEqual([messages.queries[method]]);
          expect(outcome.distinguishing).toEqual({ bit, guess });
          expect(outcome.record).toEqual({ construction: 'two-member LSAG', mode });
        }
      }
      const refused = await createRingChallenge(mode, fixture(mode, 0));
      await expect(call(refused, method, 1)).rejects.toThrow(messages.noArgument[method]);
      const twice = await createRingChallenge(mode, fixture(mode, 0));
      await call(twice, method, []);
      await expect(call(twice, method, [])).rejects.toThrow(messages.once[method]);
      const closed = await createRingChallenge(mode, fixture(mode, 0));
      await closed.finish(0);
      await expect(call(closed, method, [])).rejects.toThrow(messages.closed);
      expect(() => closed.parseResult(0)).toThrow(messages.closed);
      const wrong = await createRingChallenge(mode, fixture(mode, 0));
      expect(() => wrong.parseResult(2)).toThrow(messages.answer);
    }
  });

  it('counts null and an empty list as no argument, as the kit does', async () => {
    for (const raw of [null, [], undefined]) {
      const game = await createRingChallenge('linked', fixture('linked', 1));
      const pair = await call(game, 'pair', raw) as { reference: VerifierView; challenge: VerifierView };
      expect(pair.reference.keyImageHex).not.toBe(pair.challenge.keyImageHex);
    }
    for (const raw of [0, false, '', [0], {}]) {
      const game = await createRingChallenge('single', fixture('single', 1));
      await expect(call(game, 'signature', raw)).rejects.toThrow(messages.noArgument.signature);
    }
  });

  it('draws a fresh ring and fresh signing randomness for every game', async () => {
    const views: VerifierView[] = [];
    for (let index = 0; index < 3; index += 1) {
      const game = await createRingChallenge('single');
      views.push(await call(game, 'signature', []) as VerifierView);
    }
    expect(new Set(views.map((view) => view.ring[0]!.publicKeyHex)).size).toBe(3);
    expect(new Set(views.map((view) => view.ring[1]!.publicKeyHex)).size).toBe(3);
    expect(new Set(views.map((view) => view.c0Hex)).size).toBe(3);
    for (const view of views) await expect(verifyLsag(view.message, asSignature(view))).resolves.toBe(true);
  });

  it('verifies the signature that the take-home kit made from RFC 8032 keys', async () => {
    const view = kitSignature.signature;
    expect(view.ring.map((member) => member.publicKeyHex)).toEqual([
      'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
      '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    ]);
    await expect(verifyLsag(view.message, asSignature(view))).resolves.toBe(true);
    await expect(verifyLsag('another message', asSignature(view))).resolves.toBe(false);
  });

  it('keeps the page programs and the kit files equal', () => {
    expect(readFileSync('python/starters/single.py', 'utf8')).toBe(SINGLE_STARTER);
    expect(readFileSync('python/starters/linked.py', 'utf8')).toBe(LINKED_STARTER);
    expect(readFileSync('python/solutions/single.py', 'utf8')).toBe(SINGLE_SOLUTION);
    expect(readFileSync('python/solutions/linked.py', 'utf8')).toBe(LINKED_SOLUTION);
    for (const starter of [SINGLE_STARTER, LINKED_STARTER]) {
      expect(starter).toContain('# TODO');
      expect(starter).not.toContain('keyImageHex"] ==');
    }
  });
});
