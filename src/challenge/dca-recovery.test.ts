import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { aes128Encrypt, SHIFT_ROWS } from '../aes/aes-ref.js';
import { SBOX } from '../aes/gf.js';
import { apply32 } from '../math/gf2.js';
import { encodeNumber } from '../wb/encoding.js';
import { typeIIOffset, TYPE_II_LENGTH } from '../wb/layout.js';
import { seededRng } from '../wb/rng.js';
import type { WhiteBoxNetwork } from '../wb/types.js';
import { tyTable } from '../wb/wb-gen.js';
import { collectSelectedTrace, collectTraces, traceBit } from '../wb/wb-run.js';
import {
  AES_KEY_BYTES,
  buildDcaRecoveryInstance,
  createGlassBoxRecoveryChallenge,
  evaluateDcaRecovery,
  explainDcaRecovery,
  FULL_TRACE_SAMPLES,
  INFO_CALLS,
  MIN_TARGET_MARGIN,
  readSixteenBytes,
  recoverDcaRows,
  RETAINED_SAMPLES,
  selectedBit,
  selectLeakagePlan,
  TRACE_BUDGET,
  tracePlaintext,
  VERIFICATION_PAIRS,
  type DcaInfo,
  type DcaRecoveryInstance,
} from './dca-recovery.js';

const contractOwner = 'pins the 256-trace budget, fresh encodings and exact 16-byte answer schema';
const planOwner = 'declares one uniquely separating fresh Type-II target per key byte';
const evidenceOwner = 'checks exact equality and two withheld AES pairs independently';
const recoveryOwner = 'accepts difference-of-means recovery and rejects a fixed control';
const schemaOwner = 'enforces the info and trace budgets with strict call schemas';
const fixtureOwner = 'reproduces the independent first-round fixture with the lab\'s own table functions';
const disclosureOwner = 'info() discloses exactly the budget, the chosen bits and the S-box, never the key';
const freshnessOwner = 'draws a fresh key and fresh encodings for every game';
const tableBitOwner = 'each trace bit is the chosen output bit of that key byte\'s first-round Type II table';
const controlOwner = 'the control without the S-box gives every guess the same score and loses';
const typeOwner = 'accepts and refuses the same plaintexts and answers as the kit, in the same words';
const infoOwner = 'allows one info() call with no argument and names a second call';
const explanationOwner = 'explains every outcome in the words the kit prints';

function collectSweep(instance: DcaRecoveryInstance): Uint8Array[] {
  return Array.from({ length: TRACE_BUDGET }, (_, plaintext) => {
    return tracePlaintext(instance, new Uint8Array(AES_KEY_BYTES).fill(plaintext));
  });
}

interface SharedFixture {
  readonly key_hex: string;
  readonly mixing_rows: readonly (readonly number[])[];
  readonly nibble_encodings: readonly (readonly (readonly number[])[])[];
  readonly plan: readonly {
    readonly byte: number;
    readonly sample_index: number;
    readonly output_bit: number;
    readonly prediction_bit: number;
    readonly score_x128: number;
    readonly runner_x128: number;
  }[];
  readonly traces: readonly { readonly plaintext_hex: string; readonly trace_hex: string }[];
  readonly aes_plaintext_hex: string;
  readonly aes_ciphertext_hex: string;
}

/** The solution's difference of means with the S-box removed from the prediction. */
function recoverWithoutSbox(info: DcaInfo, rows: readonly Uint8Array[]): Uint8Array {
  const recovered = new Uint8Array(AES_KEY_BYTES);
  for (let byte = 0; byte < AES_KEY_BYTES; byte += 1) {
    const bit = info.prediction_bits[byte]!;
    let best = -1;
    for (let guess = 0; guess < 256; guess += 1) {
      let ones = 0;
      let zeros = 0;
      for (let plaintext = 0; plaintext < 256; plaintext += 1) {
        if (((plaintext ^ guess) >>> bit) & 1) ones += selectedBit(rows[plaintext]!, byte);
        else zeros += selectedBit(rows[plaintext]!, byte);
      }
      const score = Math.abs(ones / 128 - zeros / 128);
      if (score > best) {
        best = score;
        recovered[byte] = guess;
      }
    }
  }
  return recovered;
}

/** What page and kit accept, and their words; python/tests/test_kit.py reads the same file. */
const decisions = JSON.parse(
  readFileSync(new URL('../../python/fixtures/decisions.json', import.meta.url), 'utf8'),
) as {
  readonly values: readonly { readonly name: string; readonly value: unknown; readonly trace: string | null; readonly answer: string | null }[];
  readonly info_arguments: readonly { readonly name: string; readonly value: unknown; readonly info: string | null }[];
  readonly messages: { readonly second_info: string; readonly over_budget: string; readonly ended: string };
  readonly results: readonly {
    readonly exact: boolean; readonly pairs: number; readonly targets: boolean; readonly traces: number;
    readonly won: boolean; readonly title: string; readonly detail: string;
  }[];
};

/** An error with exactly this message. */
const saying = (message: string): unknown => expect.objectContaining({ message });

/** A fixture value as the page receives it from Python: {"__bytes__": hex} is a byte array. */
function wireFromJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(wireFromJson);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.__bytes__ === 'string') return fromHex(record.__bytes__);
    return Object.fromEntries(Object.entries(record).map(([key, item]) => [key, wireFromJson(item)]));
  }
  return value;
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

  it(fixtureOwner, () => {
    const fixture = JSON.parse(
      readFileSync(new URL('../../python/fixtures/capture.json', import.meta.url), 'utf8'),
    ) as SharedFixture;
    const key = fromHex(fixture.key_hex);
    // Round 0 of a network with no external encoding, built as wb-gen.ts builds it:
    // enc(MB_column . Ty_row(S(x ^ k))), from the fixture's mixing bijections and nibble encodings.
    const typeII = new Uint32Array(TYPE_II_LENGTH);
    for (let m = 0; m < 16; m += 1) {
      const column = m >>> 2;
      const row = m & 3;
      const rows = Uint32Array.from(fixture.mixing_rows[column]!);
      const wire = fixture.nibble_encodings[m]!.map((nibble) => Uint8Array.from(nibble));
      for (let x = 0; x < 256; x += 1) {
        typeII[typeIIOffset(0, column, row) + x] = encodeNumber(wire, apply32(rows, tyTable(row, SBOX[x ^ key[SHIFT_ROWS[m]!]!]!)));
      }
    }
    const plan = selectLeakagePlan({ typeII } as unknown as WhiteBoxNetwork, key);
    expect([...plan.samples]).toEqual(fixture.plan.map((entry) => entry.sample_index));
    expect([...plan.predictionBits]).toEqual(fixture.plan.map((entry) => entry.prediction_bit));
    expect([...plan.scores].map((score) => score * 128)).toEqual(fixture.plan.map((entry) => entry.score_x128));
    expect([...plan.runners].map((score) => score * 128)).toEqual(fixture.plan.map((entry) => entry.runner_x128));
    for (const { plaintext_hex, trace_hex } of fixture.traces) {
      const plaintext = fromHex(plaintext_hex);
      const packed = new Uint8Array(2);
      for (let byte = 0; byte < 16; byte += 1) {
        const m = SHIFT_ROWS.indexOf(byte);
        const output = fixture.plan[byte]!.output_bit;
        packed[byte >>> 3]! |= ((typeII[typeIIOffset(0, m >>> 2, m & 3) + plaintext[byte]!]! >>> output) & 1) << (byte & 7);
      }
      expect(toHex(packed)).toBe(trace_hex);
    }
    expect(toHex(aes128Encrypt(key, fromHex(fixture.aes_plaintext_hex)))).toBe(fixture.aes_ciphertext_hex);
  });

  it(tableBitOwner, async () => {
    const key = Uint8Array.from({ length: 16 }, (_, index) => index * 17);
    const instance = await buildDcaRecoveryInstance({ key, encodingSeed: 'table-bit' });
    const plaintext = Uint8Array.from({ length: 16 }, (_, index) => (index * 29 + 3) & 0xff);
    const trace = tracePlaintext(instance, plaintext);
    for (let byte = 0; byte < 16; byte += 1) {
      const m = SHIFT_ROWS.indexOf(byte);
      const outputBit = instance.plan.samples[byte]! - (m >>> 2) * 448 - (m & 3) * 32;
      expect(outputBit).toBeGreaterThanOrEqual(0);
      expect(outputBit).toBeLessThan(32);
      const table = typeIIOffset(0, m >>> 2, m & 3);
      const word = instance.network.typeII[table + plaintext[byte]!]!;
      expect(selectedBit(trace, byte)).toBe((word >>> outputBit) & 1);
      // ... and it is the bit the game chose: on it, the right key byte has the declared score.
      const prediction = instance.plan.predictionBits[byte]!;
      let ones = 0;
      let zeros = 0;
      for (let x = 0; x < 256; x += 1) {
        const leak = (instance.network.typeII[table + x]! >>> outputBit) & 1;
        if ((SBOX[x ^ key[byte]!]! >>> prediction) & 1) ones += leak;
        else zeros += leak;
      }
      expect(Math.abs(ones - zeros) / 128).toBe(instance.plan.scores[byte]);
    }
  });

  it(disclosureOwner, async () => {
    const key = Uint8Array.from({ length: 16 }, (_, index) => 200 - index);
    const instance = await buildDcaRecoveryInstance({ key, encodingSeed: 'disclosure' });
    const game = await createGlassBoxRecoveryChallenge({ key, encodingSeed: 'disclosure' });
    const info = await game.oracles.info([]) as unknown as Record<string, unknown>;
    expect(Object.keys(info).sort()).toEqual([
      'full_samples_per_trace', 'plaintext_bytes', 'prediction_bits', 'retained_samples_per_trace',
      'sample_indices', 'sbox', 'trace_budget', 'trace_bytes',
    ]);
    expect(info).toMatchObject({
      trace_budget: 256,
      plaintext_bytes: 16,
      trace_bytes: 2,
      full_samples_per_trace: 16_256,
      retained_samples_per_trace: 16,
    });
    expect(info.sbox).toEqual(SBOX);
    expect(info.sample_indices).toEqual([...instance.plan.samples]);
    expect(info.prediction_bits).toEqual(instance.plan.predictionBits);
    expect(JSON.stringify(info, (_, value) => (value instanceof Uint8Array ? toHex(value) : value))).not.toContain(toHex(key));
  });

  it(freshnessOwner, async () => {
    const first = await buildDcaRecoveryInstance();
    const second = await buildDcaRecoveryInstance();
    expect(toHex(first.key)).not.toBe(toHex(second.key));
    expect(first.key.every((byte) => byte === 0)).toBe(false);
    // The same key with fresh encodings gives different tables.
    const again = await buildDcaRecoveryInstance({ key: first.key });
    expect(again.network.typeII.slice(0, 4096)).not.toEqual(first.network.typeII.slice(0, 4096));
  });

  it(controlOwner, async () => {
    const key = Uint8Array.from({ length: 16 }, (_, index) => 0x30 + index);
    const instance = await buildDcaRecoveryInstance({ key, encodingSeed: 'control' });
    const rows = collectSweep(instance);
    const control = recoverWithoutSbox(instance.info, rows);
    // Without S, bit b of p ^ g equals bit b of (p ^ k) flipped by a constant, so every guess
    // scores the same and the first guess, 0, stays: the control returns the all-zero key.
    expect(control).toEqual(new Uint8Array(16));
    expect(evaluateDcaRecovery(control, instance, seededRng('control')).won).toBe(false);
    expect(recoverDcaRows(instance.info, rows).recovered).toEqual(key);
  });

  it(typeOwner, async () => {
    const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'types' });
    expect(decisions.values.length).toBeGreaterThanOrEqual(23);
    for (const { name, value, trace, answer } of decisions.values) {
      const sent = wireFromJson(value);
      if (trace === null) expect([...readSixteenBytes(sent, 'trace')], name).toEqual([...(sent as Iterable<number>)]);
      else expect(() => readSixteenBytes(sent, 'trace'), name).toThrow(saying(trace));
      if (answer === null) expect([...game.parseResult(sent)], name).toEqual([...(sent as Iterable<number>)]);
      else expect(() => game.parseResult(sent), name).toThrow(saying(answer));
    }
    // The oracle itself decides through the same function: a list works, text ends the game.
    await expect(game.oracles.trace(new Array(16).fill(0))).resolves.toHaveLength(2);
    await expect(game.oracles.trace('00'.repeat(16))).rejects.toThrow(
      'oracle.trace(plaintext) needs 16 bytes, such as bytes([7]) * 16. It got text.',
    );
    await expect(game.oracles.trace(new Uint8Array(16))).rejects.toThrow(decisions.messages.ended);
  });

  for (const [index, { name, value, info }] of decisions.info_arguments.entries()) {
    it(`${infoOwner} (${name})`, async () => {
      expect(INFO_CALLS).toBe(1);
      const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: `info-${index}` });
      if (info === null) {
        await expect(game.oracles.info(wireFromJson(value))).resolves.toBeTruthy();
        await expect(game.oracles.info([])).rejects.toThrow(saying(decisions.messages.second_info));
      } else {
        await expect(game.oracles.info(wireFromJson(value))).rejects.toThrow(saying(info));
      }
    });
  }

  it(explanationOwner, () => {
    expect(decisions.results).toHaveLength(5);
    for (const { exact, pairs, targets, traces, won, title, detail } of decisions.results) {
      expect(explainDcaRecovery({ exact, pairMatches: pairs, targetValid: targets, won }, traces)).toEqual({ title, detail });
    }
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

  for (const [index, key] of [
    new Uint8Array(16),
    new Uint8Array(16).fill(0xff),
    Uint8Array.from({ length: 16 }, (_, byte) => byte),
  ].entries()) {
    it(`${recoveryOwner} (key ${index + 1} of 3)`, async () => {
      const instance = await buildDcaRecoveryInstance({ key, encodingSeed: `recovery-${index}` });
      const rows = collectSweep(instance);
      const result = recoverDcaRows(instance.info, rows);
      expect(result.recovered).toEqual(key);
      expect(result.scores.every((score, byte) => score > result.runners[byte]!)).toBe(true);
      expect(() => recoverDcaRows(instance.info, [...rows, new Uint8Array(2)])).toThrow('exactly 256');
      expect(evaluateDcaRecovery(new Uint8Array(16).fill(0x42), instance, seededRng(`wrong-${index}`)).won).toBe(false);
    });
  }

  it(schemaOwner, async () => {
    const badInfo = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-info' });
    await expect(badInfo.oracles.info('argument')).rejects.toThrow('with no argument');

    const repeatedInfo = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-repeat' });
    await repeatedInfo.oracles.info(null);
    await expect(repeatedInfo.oracles.info(null)).rejects.toThrow(saying(decisions.messages.second_info));

    const badTrace = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'schema-trace' });
    await expect(badTrace.oracles.trace(new Uint8Array(15))).rejects.toThrow('exactly 16 bytes');
  });

  it(schemaOwner, async () => {
    const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'budget' });
    const plaintext = new Uint8Array(16);
    for (let call = 0; call < TRACE_BUDGET; call += 1) await game.oracles.trace(plaintext);
    await expect(game.oracles.trace(plaintext)).rejects.toThrow(saying(decisions.messages.over_budget));
  });

  it(contractOwner, async () => {
    const game = await createGlassBoxRecoveryChallenge({ key: new Uint8Array(16), encodingSeed: 'return-shape' });
    expect(() => game.parseResult(new Uint8Array(15))).toThrow('exactly 16 bytes');
    expect(() => game.parseResult('0000000000000000')).toThrow('must return bytes');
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
