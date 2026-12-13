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

interface Fixtures {
  schema: number;
  single_0: VerifierView;
  single_1: VerifierView;
  reference: VerifierView;
  linked_same: VerifierView;
  linked_different: VerifierView;
}

const fixtures = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as Fixtures;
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
