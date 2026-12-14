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
    'Choose a complete plaintext-byte sweep, partition the selected leakage with each S-box hypothesis, and recover all sixteen key bytes.',
  inputHint:
    `Return exactly ${AES_KEY_BYTES} AES-128 key bytes in state order. Hex text, partial keys and lists are rejected.`,
  apiHint:
    'def recover(oracle) calls info() once, then trace(plaintext) at most 256 times. Each trace accepts exactly sixteen plaintext bytes and returns two packed bytes containing the declared production-trace samples.',
  metric: {
    kind: 'recovery',
    explanation:
      'Recovery success is the fraction of fresh keys and fresh eligible internal encodings for which the exact sixteen-byte key also reproduces two withheld AES pairs. The result reports a Wilson interval; a blind AES-128 key succeeds with probability 2⁻¹²⁸.',
  },
  card: withReading('challenge', {
    construction:
      'The lab’s real Chow-style generator samples a fresh AES-128 key and fresh internal encodings, then the production evaluator retains one declared first-round table-output bit for each key byte.',
    game:
      'Recover the entire AES key from chosen-plaintext table-output traces without receiving the key, tables or internal encodings.',
    budget:
      `One free info call and ${TRACE_BUDGET} counted trace calls. Invalid calls consume their applicable allowance before failing closed.`,
    predict:
      'A complete 0–255 plaintext sweep and the absolute difference-of-means distinguisher should give one strict winner for every declared eligible target.',
  }),
  starter: `async function attack(_oracle) { return new Uint8Array(${AES_KEY_BYTES}); }`,
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns exactly sixteen AES key bytes. info() returns bytes for prediction_bits and sbox; trace() accepts and returns bytes.',
  },
  worked: {
    source: `async function attack(_oracle) { return new Uint8Array(${AES_KEY_BYTES}); }`,
    pythonSource: solution,
    title: 'Sweep the byte domain and split the means',
    prediction: 'Exact key recovery on every fresh eligible table-network trial.',
    explanation:
      'The solution submits the same chosen byte in all sixteen plaintext positions, so 256 calls cover every value for every key byte. For each guess it partitions the observed bit by the declared bit of S(p xor guess), takes the absolute difference of group means and returns the unique winner. The checker separately requires exact bytes and two fresh AES plaintext/ciphertext matches; this is key recovery from a software execution trace, not physical-power DPA.',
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
    goal: 'Recover a fresh AES-128 key from bounded traces of the authoritative white-box table implementation.',
    intro:
      'The guided lab runs DCA for you. Here your own Python program chooses the plaintexts, collects the declared trace bits and implements the distinguisher that turns them into all sixteen key bytes.',
    rules:
      'Every trial samples a fresh AES key and fresh eligible internal encodings. Call info() once, use no more than 256 exact sixteen-byte trace inputs, and return exactly sixteen bytes. The checker requires exact recovery, valid declared target margins and two independent withheld AES matches; malformed calls, wrong return types, exceptions and timeouts fail closed.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and table network. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains chosen plaintexts, two-byte bounded table-output traces and public target metadata. It never prints the hidden key or full table network before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Use one call to read the selected sample and S-box prediction bit for each byte.',
        'Cover the complete plaintext-byte domain in exactly 256 trace calls.',
        'Score every key-byte hypothesis with an absolute difference of means.',
        'Explain why fresh internal encodings change the selected samples but not the attack method.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and success interval, plus one sentence distinguishing a software table trace from a physical power trace.',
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
