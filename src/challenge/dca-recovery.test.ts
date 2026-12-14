import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { aes128Encrypt } from '../aes/aes-ref.js';
import { SBOX } from '../aes/gf.js';
import { seededRng } from '../wb/rng.js';
import { collectSelectedTrace, collectTraces, traceBit } from '../wb/wb-run.js';
import {
  AES_KEY_BYTES,
  buildDcaRecoveryInstance,
  createGlassBoxRecoveryChallenge,
  evaluateDcaRecovery,
  FULL_TRACE_SAMPLES,
  MIN_TARGET_MARGIN,
  recoverDcaRows,
  RETAINED_SAMPLES,
  selectedBit,
  TRACE_BUDGET,
  tracePlaintext,
  VERIFICATION_PAIRS,
  type DcaRecoveryInstance,
} from './dca-recovery.js';

const contractOwner = 'pins the 256-trace budget, fresh encodings and exact 16-byte answer schema';
const planOwner = 'declares one uniquely separating fresh Type-II target per key byte';
const evidenceOwner = 'checks exact equality and two withheld AES pairs independently';
const recoveryOwner = 'accepts difference-of-means recovery and rejects a fixed control';
const schemaOwner = 'enforces the info and trace budgets with strict call schemas';

function collectSweep(instance: DcaRecoveryInstance): Uint8Array[] {
  return Array.from({ length: TRACE_BUDGET }, (_, plaintext) => {
    return tracePlaintext(instance, new Uint8Array(AES_KEY_BYTES).fill(plaintext));
  });
}

interface SharedFixture {
  readonly key_hex: string;
  readonly prediction_bits: readonly number[];
  readonly flips: readonly number[];
  readonly zero_trace_hex: string;
  readonly aes_plaintext_hex: string;
  readonly aes_ciphertext_hex: string;
}

function fromHex(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
}

function toHex(value: Uint8Array): string {
  return [...value].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

describe('Glass Box DCA recovery Challenge', () => {
  it(contractOwner, () => {
    expect(TRACE_BUDGET).toBe(256);
    expect(AES_KEY_BYTES).toBe(16);
    expect(FULL_TRACE_SAMPLES).toBe(16_256);
    expect(RETAINED_SAMPLES).toBe(16);
    expect(VERIFICATION_PAIRS).toBe(2);
    expect(MIN_TARGET_MARGIN).toBeGreaterThan(0);
  });

  it('independently reproduces the shared browser/Python oracle fixture', () => {
    const fixture = JSON.parse(
      readFileSync(new URL('../../python/fixtures/capture.json', import.meta.url), 'utf8'),
    ) as SharedFixture;
    const key = fromHex(fixture.key_hex);
    const selected = Uint8Array.from({ length: AES_KEY_BYTES }, (_, byte) => {
      return ((SBOX[key[byte]!]! >>> fixture.prediction_bits[byte]!) & 1) ^ fixture.flips[byte]!;
    });
    const packed = new Uint8Array(RETAINED_SAMPLES >>> 3);
    for (let byte = 0; byte < selected.length; byte += 1) {
      packed[byte >>> 3]! |= selected[byte]! << (byte & 7);
    }
    expect(toHex(packed)).toBe(fixture.zero_trace_hex);
    expect(toHex(aes128Encrypt(key, fromHex(fixture.aes_plaintext_hex)))).toBe(fixture.aes_ciphertext_hex);
  });

  it(planOwner, async () => {
    const instance = await buildDcaRecoveryInstance({
      key: Uint8Array.from({ length: 16 }, (_, index) => index * 11),
      encodingSeed: 'plan-owner',
    });
    expect(instance.plan.samples).toHaveLength(16);
    expect(instance.plan.predictionBits).toHaveLength(16);
    for (let byte = 0; byte < 16; byte += 1) {
      expect(instance.plan.samples[byte]).toBeLessThan(1_792);
      expect(instance.plan.predictionBits[byte]).toBeLessThan(8);
      expect(instance.plan.scores[byte]! - instance.plan.runners[byte]!).toBeGreaterThanOrEqual(MIN_TARGET_MARGIN);
    }
    expect(instance.info.sbox).toEqual(SBOX);
  });

  it('the bounded trace projection is byte-for-byte the named production trace bits', async () => {
    const instance = await buildDcaRecoveryInstance({ key: new Uint8Array(16), encodingSeed: 'projection' });
    const input = Uint8Array.from({ length: 16 }, (_, index) => index * 7);
    const full = collectTraces(instance.network, input, 1);
    const selected = collectSelectedTrace(instance.network, input, instance.plan.samples);
    const packed = tracePlaintext(instance, input);
    for (let byte = 0; byte < 16; byte += 1) {
      expect(selected[byte]).toBe(traceBit(full, instance.plan.samples[byte]!, 0));
      expect(selectedBit(packed, byte)).toBe(selected[byte]);
    }
  });

  it(recoveryOwner, async () => {
    for (const [index, key] of [
      new Uint8Array(16),
      new Uint8Array(16).fill(0xff),
      Uint8Array.from({ length: 16 }, (_, byte) => byte),
    ].entries()) {
      const instance = await buildDcaRecoveryInstance({ key, encodingSeed: `recovery-${index}` });
      const rows = collectSweep(instance);
      const result = recoverDcaRows(instance.info, rows);
      expect(result.recovered).toEqual(key);
      expect(result.scores.every((score, byte) => score > result.runners[byte]!)).toBe(true);
      expect(() => recoverDcaRows(instance.info, [...rows, new Uint8Array(2)])).toThrow('exactly 256');
      expect(evaluateDcaRecovery(new Uint8Array(16).fill(0x42), instance, seededRng(`wrong-${index}`)).won).toBe(false);
    }
  });

  it(schemaOwner, async () => {
    const badInfo = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-info' });
    await expect(badInfo.oracles.info('argument')).rejects.toThrow('with no argument');

    const repeatedInfo = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-repeat' });
    await repeatedInfo.oracles.info(null);
    await expect(repeatedInfo.oracles.info(null)).rejects.toThrow('at most 1');

    const badTrace = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-trace' });
    await expect(badTrace.oracles.trace(new Uint8Array(15))).rejects.toThrow('exactly 16 bytes');
  });

  it(schemaOwner, async () => {
    const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'budget' });
    const plaintext = new Uint8Array(16);
    for (let call = 0; call < TRACE_BUDGET; call += 1) await game.oracles.trace(plaintext);
    await expect(game.oracles.trace(plaintext)).rejects.toThrow('Over budget');
  });

  it(contractOwner, async () => {
    const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'return-shape' });
    expect(() => game.parseResult(new Uint8Array(15))).toThrow('exactly 16 bytes');
    expect(() => game.parseResult('0000000000000000')).toThrow('byte array');
  });

  it(evidenceOwner, async () => {
    const key = Uint8Array.from({ length: 16 }, (_, index) => 255 - index);
    const game = await createGlassBoxRecoveryChallenge({
      key,
      encodingSeed: 'finish',
      verificationSeed: 'finish-pairs',
    });
    const info = await game.oracles.info(null);
    const rows: Uint8Array[] = [];
    for (let plaintext = 0; plaintext < 256; plaintext += 1) {
      rows.push(await game.oracles.trace(new Uint8Array(16).fill(plaintext)) as Uint8Array);
    }
    const recovered = recoverDcaRows(info as never, rows).recovered;
    const outcome = await game.finish(game.parseResult(recovered));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toMatchObject({
      exact_key: true,
      withheld_pairs_matching: 2,
      target_margin_valid: true,
      traces_used: 256,
    });
  });

  it(evidenceOwner, async () => {
    const instance = await buildDcaRecoveryInstance({ key: new Uint8Array(16), encodingSeed: 'evidence' });
    expect(evaluateDcaRecovery(new Uint8Array(15), instance, seededRng('short')).won).toBe(false);
    const wrong = new Uint8Array(16);
    wrong[7] = 1;
    const result = evaluateDcaRecovery(wrong, instance, seededRng('wrong'));
    expect(result.exact).toBe(false);
    expect(result.pairMatches).toBeLessThan(VERIFICATION_PAIRS);
    expect(result.won).toBe(false);

    const complement = Uint8Array.from(instance.key, (byte) => byte ^ 0xff);
    expect(evaluateDcaRecovery(complement, instance, seededRng('complement')).exact).toBe(false);

    const pairOnly = evaluateDcaRecovery(
      instance.key,
      { ...instance, key: new Uint8Array(16).fill(0xa5) },
      seededRng('pair-only'),
    );
    expect(pairOnly).toMatchObject({ exact: false, pairMatches: 2, targetValid: true, won: false });

    const otherNetwork = await buildDcaRecoveryInstance({
      key: new Uint8Array(16).fill(0xff),
      encodingSeed: 'evidence-other-network',
    });
    const exactOnly = evaluateDcaRecovery(
      instance.key,
      { ...instance, network: otherNetwork.network },
      seededRng('exact-only'),
    );
    expect(exactOnly).toMatchObject({ exact: true, pairMatches: 0, targetValid: true, won: false });

    const targetInvalid = evaluateDcaRecovery(
      instance.key,
      {
        ...instance,
        plan: {
          ...instance.plan,
          scores: new Float64Array(16),
          runners: new Float64Array(16).fill(1),
        },
      },
      seededRng('target-invalid'),
    );
    expect(targetInvalid).toMatchObject({ exact: true, pairMatches: 2, targetValid: false, won: false });
  });
});
