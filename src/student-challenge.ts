import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/difference_of_means.py?raw';
import {
  AES_KEY_BYTES,
  TRACE_BUDGET,
  createGlassBoxRecoveryChallenge,
} from './challenge/dca-recovery.js';
import { withReading } from './reading.js';

export const PYTHON_STARTER = starter;
export const PYTHON_DCA_RECOVERY = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'glass-box-dca-key-recovery',
  label: 'Recover the AES-128 key from table traces',
  description:
    'Choose plaintexts, collect one table bit per key byte for each of them, and find all 16 key bytes with a difference of means.',
  inputHint:
    `Return the ${AES_KEY_BYTES} key bytes as bytes, key byte 0 first (a list of ${AES_KEY_BYTES} whole numbers from 0 to 255 works too). Text, or a different length, ends the game as an error.`,
  apiHint:
    `oracle.info() is free and may be called once. oracle.trace(plaintext) takes exactly ${AES_KEY_BYTES} bytes and returns 2 bytes: bit i, (trace[i // 8] >> (i % 8)) & 1, is the chosen table bit for key byte i. You may call trace at most ${TRACE_BUDGET} times.`,
  metric: {
    kind: 'recovery',
    explanation:
      'Success rate: the share of games in which your program returned the exact key. Every game has a new random key and new random encodings. A program that guesses the key wins with probability 2⁻¹²⁸.',
  },
  card: withReading('challenge', {
    construction:
      'The Chow-style table program that Act 2 builds, with no external encodings, and with a new random AES-128 key and new random internal encodings in every game. In the first round, key byte i goes into one Type II table: the table looks up S(p XOR k) for the plaintext byte p and stores it through a random mixing bijection and random 4-bit encodings.',
    game:
      'For each key byte the game picks one output bit of that byte\'s first-round table, and one bit of the S-box output to predict, so that a difference of means can find the key byte. The game used the key to choose them; in a real attack you would have to test many samples of the trace yourself. info() tells you which S-box bit to predict. You never see the key, the tables or the encodings.',
    budget:
      `info(): free, at most once. trace(plaintext): at most ${TRACE_BUDGET} calls. A call over the budget, a second info() or a wrong argument ends the game as an error.`,
    predict:
      `What success rate do you expect from a difference of means that uses all ${TRACE_BUDGET} traces, and what from one that uses only half of them? For one key byte, how many of the 256 guesses should share the highest score?`,
  }),
  starter: `async function attack(_oracle) { return new Uint8Array(${AES_KEY_BYTES}); }`,
  python: {
    starter,
    apiHint:
      `def recover(oracle) -> bytes: return the ${AES_KEY_BYTES} key bytes. oracle.info() (free, at most once) returns a dict; its prediction_bits and sbox are bytes. oracle.trace(plaintext) takes exactly ${AES_KEY_BYTES} bytes and returns 2 bytes: bit i, (trace[i // 8] >> (i % 8)) & 1, is the chosen table bit for key byte i. At most ${TRACE_BUDGET} trace calls.`,
  },
  worked: {
    source: `async function attack(_oracle) { return new Uint8Array(${AES_KEY_BYTES}); }`,
    pythonSource: solution,
    title: 'Send every byte value, then compare the means',
    prediction: 'The right key in every game: the game chose bits for which the right guess has the highest score.',
    explanation:
      'Trace number v uses the plaintext with the byte v in all 16 positions, so in 256 traces each key byte\'s table sees every possible input byte once. For each key byte and each guess g, the program splits the 256 plaintext bytes p into two groups by the chosen bit of S(p XOR g) and compares the average table bit of the two groups. Only the right guess predicts a value that the program really computes, and on the bits that the game chose its two averages are furthest apart. The random 4-bit encodings scramble each value, but the stored bit still depends on the S-box output strongly enough to show this difference. Act 5 shows what does stop this attack: encodings applied outside the program, so that you do not know the byte that enters the first table and cannot compute S(p XOR g). This is an attack on a recorded software trace, not on measurements of power.',
  },
  createGame: () => createGlassBoxRecoveryChallenge(),
};

export function mountGlassBoxChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a fresh AES-128 key from at most 256 traces of this lab\'s white-box table program.',
    intro:
      'Act 4 runs this attack for you. Here you write it yourself. Your program chooses plaintexts, gets one table bit per key byte for each plaintext, and must find all 16 key bytes. It never sees the key, the tables or the encodings.',
    rules:
      'Every game has a new random key and new random encodings. Call info() at most once and trace() at most 256 times, each time with exactly 16 bytes. Return the 16 key bytes as bytes. You win when your bytes are exactly the key; the game also checks that they encrypt two new random plaintexts as the white-box program does. A broken rule, an error in your program or the 4-second time limit ends the game and the batch as an error, and an error is never counted as a win or a loss.',
    runtimeHint:
      'Each game runs your program again from the start, against a new game. Python runs in a separate, sandboxed frame and cannot see the game. A game may take at most 4 seconds; then Python is stopped, and the next Run starts it again.',
    traceHint:
      'This list shows every oracle call of the last game: what your program sent and what came back. It never shows the key or the tables.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Call info() and print prediction_bits: for key byte i, it says which bit of the S-box output to predict.',
        'Plan the plaintexts so that every key byte\'s table sees all 256 input values within 256 trace calls.',
        'For one key byte, score all 256 guesses with a difference of means and print the two best scores.',
        'Remove the S-box from the prediction (predict the bit of p XOR g instead) and run again. Explain why all 256 guesses now get the same score.',
        'Explain why new random encodings in every game do not stop the attack.',
      ],
      handIn:
        'Your Python program, its success rate with the interval for 10 games, and two sentences: why the prediction needs the S-box, and how a recorded software trace differs from a power trace.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'glass-box-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'glass-box-dca-key-recovery.json',
  });
}
