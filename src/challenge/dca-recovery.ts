import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { aes128Encrypt, SHIFT_ROWS } from '../aes/aes-ref.js';
import { SBOX } from '../aes/gf.js';
import { typeIIOffset } from '../wb/layout.js';
import { seededRng, systemRng, type Rng } from '../wb/rng.js';
import { buildNetwork } from '../wb/wb-gen.js';
import { collectSelectedTrace, makeScratch, runNetwork } from '../wb/wb-run.js';
import type { WhiteBoxNetwork } from '../wb/types.js';

export const TRACE_BUDGET = 256;
export const AES_KEY_BYTES = 16;
export const FULL_TRACE_SAMPLES = 16_256;
export const RETAINED_SAMPLES = AES_KEY_BYTES;
export const VERIFICATION_PAIRS = 2;
export const INFO_CALLS = 1;
// With one observation of each byte value, every balanced S-box-bit partition
// has 128 members, so two candidate scores differ by a whole multiple of 2/128.
// Any floor above 0 and below that step means: a strict winner.
export const MIN_TARGET_MARGIN = 1 / 256;

export interface DcaInfo {
  readonly trace_budget: number;
  readonly plaintext_bytes: number;
  readonly trace_bytes: number;
  readonly full_samples_per_trace: number;
  readonly retained_samples_per_trace: number;
  readonly sample_indices: readonly number[];
  readonly prediction_bits: Uint8Array;
  readonly sbox: Uint8Array;
}

export interface LeakagePlan {
  readonly samples: Uint16Array;
  readonly predictionBits: Uint8Array;
  readonly scores: Float64Array;
  readonly runners: Float64Array;
}

export interface DcaRecoveryInstance {
  readonly key: Uint8Array;
  readonly network: WhiteBoxNetwork;
  readonly plan: LeakagePlan;
  readonly info: DcaInfo;
}

export interface DcaChannelResult {
  readonly recovered: Uint8Array;
  readonly scores: Float64Array;
  readonly runners: Float64Array;
}

function noArgument(argument: unknown): boolean {
  return argument === null
    || argument === undefined
    || (Array.isArray(argument) && argument.length === 0);
}

function walshHadamard(values: Float64Array): void {
  for (let width = 1; width < values.length; width <<= 1) {
    for (let start = 0; start < values.length; start += width << 1) {
      for (let offset = 0; offset < width; offset += 1) {
        const left = values[start + offset]!;
        const right = values[start + width + offset]!;
        values[start + offset] = left + right;
        values[start + width + offset] = left - right;
      }
    }
  }
}

const PREDICTION_SPECTRA: readonly Float64Array[] = Array.from({ length: 8 }, (_, bit) => {
  const spectrum = Float64Array.from(SBOX, (value) => (value >>> bit) & 1);
  walshHadamard(spectrum);
  return spectrum;
});

/** Exact difference-of-means scores for all 256 XOR key hypotheses. */
function populationScores(leak: Float64Array, total: number, predictionBit: number): Float64Array {
  const leakSpectrum = leak.slice();
  walshHadamard(leakSpectrum);
  const product = new Float64Array(256);
  const prediction = PREDICTION_SPECTRA[predictionBit]!;
  for (let value = 0; value < 256; value += 1) {
    product[value] = leakSpectrum[value]! * prediction[value]!;
  }
  walshHadamard(product);
  for (let guess = 0; guess < 256; guess += 1) {
    const hits = product[guess]! / 256;
    product[guess] = Math.abs((2 * hits - total) / 128);
  }
  return product;
}

/** Select one fresh, declared first-round Type-II output bit per key byte. */
export function selectLeakagePlan(network: WhiteBoxNetwork, key: Uint8Array): LeakagePlan {
  const samples = new Uint16Array(AES_KEY_BYTES);
  const predictionBits = new Uint8Array(AES_KEY_BYTES);
  const winners = new Float64Array(AES_KEY_BYTES);
  const runners = new Float64Array(AES_KEY_BYTES);
  for (let byte = 0; byte < AES_KEY_BYTES; byte += 1) {
    const mapped = SHIFT_ROWS.indexOf(byte);
    const column = mapped >>> 2;
    const row = mapped & 3;
    const table = typeIIOffset(0, column, row);
    let bestOutputBit = -1;
    let bestPredictionBit = -1;
    let bestScore = -1;
    let bestRunner = -1;
    let bestMargin = -1;
    for (let outputBit = 0; outputBit < 32; outputBit += 1) {
      const leak = Float64Array.from(
        { length: 256 },
        (_, plaintext) => (network.typeII[table + plaintext]! >>> outputBit) & 1,
      );
      const total = leak.reduce((sum, value) => sum + value, 0);
      for (let predictionBit = 0; predictionBit < 8; predictionBit += 1) {
        const scores = populationScores(leak, total, predictionBit);
        const correct = scores[key[byte]!]!;
        let runner = -1;
        for (let guess = 0; guess < 256; guess += 1) {
          if (guess !== key[byte] && scores[guess]! > runner) runner = scores[guess]!;
        }
        const margin = correct - runner;
        if (margin > bestMargin) {
          bestOutputBit = outputBit;
          bestPredictionBit = predictionBit;
          bestScore = correct;
          bestRunner = runner;
          bestMargin = margin;
        }
      }
    }
    if (bestMargin < MIN_TARGET_MARGIN) {
      throw new Error(`Fresh encoding for byte ${byte} has no reviewed first-order leakage target.`);
    }
    samples[byte] = column * 448 + row * 32 + bestOutputBit;
    predictionBits[byte] = bestPredictionBit;
    winners[byte] = bestScore;
    runners[byte] = bestRunner;
  }
  return { samples, predictionBits, scores: winners, runners };
}

function packSelected(values: Uint8Array): Uint8Array {
  const packed = new Uint8Array(RETAINED_SAMPLES >>> 3);
  for (let index = 0; index < values.length; index += 1) {
    packed[index >>> 3]! |= values[index]! << (index & 7);
  }
  return packed;
}

export function selectedBit(trace: Uint8Array, byte: number): number {
  return (trace[byte >>> 3]! >>> (byte & 7)) & 1;
}

/** How a value that is not bytes is named to the student, in Python words (the kit uses the same words). */
function describeWireKind(value: unknown): string {
  if (value === null || value === undefined) return 'nothing (None)';
  if (typeof value === 'boolean') return 'True or False';
  if (typeof value === 'number') return 'a number';
  if (typeof value === 'string') return 'text';
  return 'a dict';
}

/**
 * Sixteen bytes from the student's program: Python bytes, or a list of whole
 * numbers from 0 to 255. Everything else is refused in Python words; the kit's
 * read_bytes in python/oracle.py decides the same way.
 */
export function readSixteenBytes(value: unknown, where: 'trace' | 'result'): Uint8Array {
  if (!(value instanceof Uint8Array) && !Array.isArray(value)) {
    throw new TypeError(where === 'trace'
      ? `oracle.trace(plaintext) needs 16 bytes, such as bytes([7]) * 16. It got ${describeWireKind(value)}.`
      : `recover(oracle) must return bytes: the 16 key bytes, such as bytes(key). It returned ${describeWireKind(value)}.`);
  }
  return readBytes(value, where === 'trace' ? 'oracle.trace(plaintext)' : 'recover(oracle) result', { exact: AES_KEY_BYTES });
}

export function tracePlaintext(instance: DcaRecoveryInstance, plaintext: Uint8Array): Uint8Array {
  if (plaintext.length !== AES_KEY_BYTES) {
    throw new TypeError('oracle.trace(plaintext) needs exactly 16 plaintext bytes.');
  }
  return packSelected(collectSelectedTrace(instance.network, plaintext, instance.plan.samples));
}

export function recoverDcaRows(info: DcaInfo, rows: readonly Uint8Array[]): DcaChannelResult {
  if (rows.length !== TRACE_BUDGET) throw new Error(`DCA needs exactly ${TRACE_BUDGET} chosen-plaintext traces.`);
  const recovered = new Uint8Array(AES_KEY_BYTES);
  const winners = new Float64Array(AES_KEY_BYTES);
  const runners = new Float64Array(AES_KEY_BYTES);
  for (let byte = 0; byte < AES_KEY_BYTES; byte += 1) {
    const bit = info.prediction_bits[byte]!;
    let winnerGuess = 0;
    let winnerScore = -1;
    let runnerScore = -1;
    for (let guess = 0; guess < 256; guess += 1) {
      let zeroSum = 0;
      let oneSum = 0;
      let zeroCount = 0;
      let oneCount = 0;
      for (let plaintext = 0; plaintext < 256; plaintext += 1) {
        const predicted = (info.sbox[plaintext ^ guess]! >>> bit) & 1;
        const observed = selectedBit(rows[plaintext]!, byte);
        if (predicted) {
          oneSum += observed;
          oneCount += 1;
        } else {
          zeroSum += observed;
          zeroCount += 1;
        }
      }
      const score = Math.abs(oneSum / oneCount - zeroSum / zeroCount);
      if (score > winnerScore) {
        runnerScore = winnerScore;
        winnerScore = score;
        winnerGuess = guess;
      } else if (score > runnerScore) {
        runnerScore = score;
      }
    }
    recovered[byte] = winnerGuess;
    winners[byte] = winnerScore;
    runners[byte] = runnerScore;
  }
  return { recovered, scores: winners, runners };
}

export async function buildDcaRecoveryInstance(
  options: { readonly key?: Uint8Array; readonly encodingSeed?: string } = {},
): Promise<DcaRecoveryInstance> {
  const key = options.key?.slice() ?? systemRng().bytes(AES_KEY_BYTES);
  if (key.length !== AES_KEY_BYTES) throw new Error('The Challenge key must be exactly 16 bytes.');
  let network: WhiteBoxNetwork | undefined;
  let plan: LeakagePlan | undefined;
  for (let attempt = 0; attempt < 64 && plan === undefined; attempt += 1) {
    const rng: Rng = options.encodingSeed === undefined
      ? systemRng()
      : seededRng(`${options.encodingSeed}:eligible:${attempt}`);
    const candidate = buildNetwork(key, 'none', rng).network;
    try {
      plan = selectLeakagePlan(candidate, key);
      network = candidate;
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes('no reviewed first-order leakage target')) throw error;
    }
  }
  if (network === undefined || plan === undefined) {
    throw new Error('Could not sample a fresh encoding with sixteen declared first-order targets.');
  }
  const info: DcaInfo = {
    trace_budget: TRACE_BUDGET,
    plaintext_bytes: AES_KEY_BYTES,
    trace_bytes: RETAINED_SAMPLES >>> 3,
    full_samples_per_trace: FULL_TRACE_SAMPLES,
    retained_samples_per_trace: RETAINED_SAMPLES,
    sample_indices: [...plan.samples],
    prediction_bits: plan.predictionBits.slice(),
    sbox: SBOX.slice(),
  };
  return { key, network, plan, info };
}

export interface DcaRecoveryEvaluation {
  readonly exact: boolean;
  readonly pairMatches: number;
  readonly targetValid: boolean;
  readonly won: boolean;
}

export function evaluateDcaRecovery(
  answer: Uint8Array,
  instance: DcaRecoveryInstance,
  verificationRng: Rng = systemRng(),
): DcaRecoveryEvaluation {
  const exact = answer.length === AES_KEY_BYTES
    && answer.every((byte, index) => byte === instance.key[index]);
  let pairMatches = 0;
  for (let pair = 0; pair < VERIFICATION_PAIRS && answer.length === AES_KEY_BYTES; pair += 1) {
    const plaintext = verificationRng.bytes(AES_KEY_BYTES);
    const authoritative = runNetwork(instance.network, plaintext, makeScratch());
    const candidate = aes128Encrypt(answer, plaintext);
    if (candidate.every((byte, index) => byte === authoritative[index])) pairMatches += 1;
  }
  const targetValid = instance.plan.scores.every(
    (score, index) => score - instance.plan.runners[index]! >= MIN_TARGET_MARGIN,
  );
  const won = exact && pairMatches === VERIFICATION_PAIRS && targetValid;
  return { exact, pairMatches, targetValid, won };
}

/** What the student reads after a game; the kit prints the same words. */
export function explainDcaRecovery(
  result: DcaRecoveryEvaluation,
  tracesUsed: number,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'AES-128 key recovered',
      detail: `Your 16 bytes are the key of this game. They also encrypt two new random plaintexts as the white-box program does. Traces used: ${tracesUsed} of ${TRACE_BUDGET}.`,
    };
  }
  const title = 'Key not recovered';
  if (!result.exact) {
    return { title, detail: 'Your 16 bytes are not the key of this game. One wrong byte is enough to lose: byte i of your answer must be key byte i.' };
  }
  if (result.pairMatches !== VERIFICATION_PAIRS) {
    return { title, detail: 'Your 16 bytes did not encrypt the two test plaintexts as the white-box program does.' };
  }
  return { title, detail: 'This game had no leaking table bit for some key byte, so no answer could win it.' };
}

export async function createGlassBoxRecoveryChallenge(
  options: { readonly key?: Uint8Array; readonly encodingSeed?: string; readonly verificationSeed?: string } = {},
): Promise<StudentGame<Uint8Array>> {
  const instance = await buildDcaRecoveryInstance(options);
  let infoCalls = 0;
  const verifyRng = options.verificationSeed === undefined ? systemRng() : seededRng(options.verificationSeed);
  return createBudgetedGame<Uint8Array>({
    budget: TRACE_BUDGET,
    // One more than INFO_CALLS, so that a second info() call ends the game with this
    // lab's own message ("at most once") rather than the shared one.
    publicLimit: INFO_CALLS + 1,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          infoCalls += 1;
          if (infoCalls > INFO_CALLS) throw new Error('Call oracle.info() at most once.');
          if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');
          return instance.info as unknown as WireValue;
        },
      },
      trace: {
        counted: true,
        run(argument: unknown): WireValue {
          const plaintext = readSixteenBytes(argument, 'trace');
          return tracePlaintext(instance, plaintext);
        },
      },
    },
    parseResult(raw: unknown): Uint8Array {
      return readSixteenBytes(raw, 'result');
    },
    judge(answer: Uint8Array, log: readonly KitLogEntry[]): KitJudgement {
      const result = evaluateDcaRecovery(answer, instance, verifyRng);
      const tracesUsed = log.filter((entry) => entry.method === 'trace').length;
      return {
        won: result.won,
        ...explainDcaRecovery(result, tracesUsed),
        record: {
          exact_key: result.exact,
          withheld_pairs_matching: result.pairMatches,
          target_margin_valid: result.targetValid,
          traces_used: tracesUsed,
          trace_budget: TRACE_BUDGET,
        },
      };
    },
  });
}
