# Glass Box

**Chow-style white-box AES-128, built in your browser and attacked from two
directions: a statistical attack that takes the key out of a few hundred
execution traces, and an algebraic one that strips the encodings off the tables
without running the program at all.**

[Live demo](https://systemslibrarian.github.io/crypto-lab-glass-box/)

![256 candidate values for one key byte competing on the left, one standing well
clear of the dashed second-best line; on the right the same traces split by the
bit that candidate predicts, with one column of samples separating light from
dark and the two group means pulling apart beneath it.](public/og-image.png)

*Rendered from a live run by `npm run og`, not drawn — so the picture cannot
drift away from what the page does.*

---

## What It Is

White-box cryptography asks a question ordinary cryptography does not: can a
program keep a key secret from someone who owns the machine it runs on, can read
every byte of it, run it as often as they like on inputs they choose, and watch
every value it puts in memory? Software that has to decrypt on hardware its owner
controls — a streaming client, a payment app, a licence check — has to answer it
somehow, because it ships the key inside the binary.

The final **Challenge** turns the same attack into student-written Python:
choose up to 256 plaintexts, collect one table bit per key byte for each, and
recover a fresh AES-128 key yourself.

Chow, Eisen, Johnson and van Oorschot answered it in 2002 (SAC 2002) with the
construction everything since is built on: **do not store the key at all**. Rewrite
AES as a network of lookup tables, build each table with the round key already
folded in, and scramble every value passing between tables with a secret random
bijection so no intermediate is a plain AES value either. This lab builds that,
for real, from a key you choose, and then attacks it from both directions the
literature takes.

**Be precise about what each one reaches.** Differential computation analysis, in
Act 4, recovers the key: all sixteen bytes, from a few hundred traces of the
program's own table lookups. The algebraic attack in Act 6 runs step A1 of BGE
and recovers the round's output ENCODINGS from the tables, with no traces at all
— which is the foundation the published attack builds on to reach the key, and
the reaching is not implemented here. Two attack families, two different things
recovered on this page, and the README says which is which because a demo that
blurs them is teaching the wrong thing.

**The primitives, exactly.** AES-128 as FIPS 197 defines it, with the S-box
assembled from the GF(2^8) multiplicative inverse and the section 5.1.1 affine map
rather than transcribed. Chow's table network at full size: T-boxes, Ty_i tables
for MixColumns, nibble XOR tables, random 4-bit internal encodings on every wire,
and the 8x8 and 32x32 GF(2) mixing bijections of his section 3.2 — 2,032 tables
and 724 KiB for the plain form, 4,016 tables and 1.43 MiB when the external
encodings are compiled in.
Differential computation analysis exactly as Bos, Hubain, Michiels and Teuwen
describe it (CHES 2016): a difference of means over a software execution trace,
with 4,096 hypotheses scored per attack. Step A1 of the Billet–Gilbert–Ech-Chatbi
algebraic attack (SAC 2004), run live on the tables.

**The security model.** The attacker holds the program. That is the whole model,
and it is the one white-box cryptography was invented for. Nothing is assumed
about the attacker's side channels, timing or fault capability, because they do
not need any: they can read the tables.

**Not production crypto.** It runs entirely in your browser with no backend, the
key lives for as long as the tab does and is never sent anywhere, and the whole
point of it is to be broken. Do not use it to protect anything.

### The mathematics, in one paragraph

Chow reorders the AES round so ShiftRows comes first, which lets a single
256-entry table hold "add this round key byte, then apply the S-box". MixColumns
is folded into the same lookup by composing it with Ty_i, which spreads one input
byte across all four bytes of a column; the four results are summed by a tree of
4-bit XOR tables, because a table XOR-ing two bytes would need 65,536 entries and
one XOR-ing two nibbles needs 256. The full derivation of the BGE step this lab
runs — why composing one round's tables makes every internal encoding cancel, and
why the resulting set of 256 permutations is a group isomorphic to (GF(2^8), XOR)
— is a progressive-disclosure panel inside Act 6, next to the computation that
performs it, rather than a separate document that could drift from the code.

---

## Exhibits

There is a guided route across the top of the page: one primary action, a rail
showing the five stages, and a next step chosen from what your last run actually
produced. It guides without gating — every act, control, derivation and caveat
below is on the page and reachable at all times, and the route never presses a
button for you, because causing the failure is the point.

1. **The white-box threat model.** Plain language, no hex: what the attacker can
   do, and why "do not store the key" is a structural claim rather than a
   difficulty claim.
2. **Build the glass box.** Enter or generate an AES-128 key. The page compiles it
   into the table network in your browser and then checks that network against
   WebCrypto — an independent AES — on random blocks, and against the FIPS 197
   (2001) Appendix C.1 vector, before telling you anything else. The table inventory and
   the program size are read off the arrays that were allocated. A diagram of one
   column draws encoded wires solid and un-encoded ones hollow, puts remote
   encodings outside the program boundary, and has no box holding the key.
3. **Make the program tell on itself.** Run N traced encryptions and record the
   output of every table lookup, in order, into a preallocated bit matrix. The
   buffer size is computed before it is allocated. The trace looks like noise,
   which is the honest result and the reason the next act is needed.
4. **Take the key out of the trace.** For each key byte and each of 256 candidate
   values, predict one bit of a first-round intermediate, split the traces by that
   prediction, and measure the difference in the averages. Two targets — the
   SubBytes output and the multiplicative inverse inside it — which can be
   combined. A sixteen-cell strip shows what was recovered, what was missed, and
   the margin between each byte's best and second-best candidate, computed without
   the key. And the mechanism itself, beside the result: the same traces split by
   the predicted bit, with the two group means drawn beneath as a pair of bars per
   sample. Under the value the attack chose, one pair pulls apart. Under a
   deliberately wrong value, differences can remain because of sampling noise and correlations; the measured plots do not prove a guess by themselves.

   Underneath it, **Bos et al.'s Tables 1 and 2, rebuilt on your own instance**:
   the rank of the true byte under every target and prediction bit. Their
   observation is that a bit which does not leak usually ranks the true byte
   *last* rather than at random, and that this too can be used to recover the key.
   It reproduces here — about 90 per cent of cells sit at rank 1 or rank 256 where
   an even spread would give 0.8 per cent — and it is offered as a second
   distinguisher you can select and measure. It needs more traces than the
   ordinary reading, and the page says so.
5. **What actually stops it: where the encoding lives.** Five states, each
   measured rather than asserted, accumulating into a comparison table: no
   external encodings; encodings compiled into the program; and encodings applied
   remotely on both sides, on the input side only, and on the output side only.
6. **The algebraic route.** BGE step A1, run live on the tables you built, with no
   traces at all. It extracts a group of 256 permutations from the tables, verifies
   it is isomorphic to (GF(2^8), XOR), and reports each output encoding stripped to
   a GF(2)-affine map — checkable on screen without any secret, because a quantity
   that varied before the recovered map is applied is constant after it.
7. **What came after.** Lepoint et al. (SAC 2013) cutting BGE to 2^22, and
   Rivain–Wang (TCHES 2019) breaking encodings wider than 4 bits.
8. **Challenge.** Write `recover(oracle) -> bytes` in Python, collect one
   first-round table bit per key byte for each plaintext you choose, and return
   the exact fresh AES-128 key.

---

## When to Use It

Use it to understand why "the key is not in the binary" is a different claim from
"the key cannot be extracted from the binary", and what it costs to get from one
to the other. It is the right demo for anyone who has been told that a white-box
implementation makes a shipped key safe.

**Do NOT use it to protect anything**, and do not read any result here as a
statement about white-box schemes in general. Every measurement on this page is
about the construction this page builds and the papers it cites. In particular,
do not read Act 4 as "4-bit encodings leak, wider ones are safe" — Rivain and Wang
broke encodings wider than 4 bits, including a byte-encoded implementation that
plain DCA had failed on. Nibble width is why FIRST-ORDER difference of means works
on Chow's design; it is not the boundary of the attack family.

---

## Live Demo

<https://systemslibrarian.github.io/crypto-lab-glass-box/>

Type a key or press Generate, press Trace it, press Run the attack, and watch
fourteen or so of the sixteen key bytes come back. Then tick the second target and
run it again to see whether the combined targets recover the rest on that instance. Then change where the external encodings live in Act
2 and see which of those changes does anything. Then run Act 6, which recovers the
encodings from the tables without running the program once.

---

## Challenge: Write the DCA in Python

The page ends with a shared **Recover / Advanced** panel. You write
`def recover(oracle) -> bytes:` and return the 16 key bytes, key byte 0 first.

**The game.** Every game has a new random AES-128 key and new random internal
encodings for this lab's Chow-style table program (Act 2's construction, with
no external encodings), drawn with `crypto.getRandomValues`. In the first round,
key byte i goes into one Type II table, which looks up S(p XOR k) and stores it
through a random mixing bijection and random 4-bit encodings. For each key
byte the game picks one output bit of that table, and one bit of the S-box
output to predict, so that a difference of means can find the key byte. It
uses the key to choose them, so the student is told where the leak is; a real
attacker would have to test many samples of the trace. A network in which some
key byte has no such bit is drawn again; that is about one network in three (79
of 250 in an independent simulation).

**The oracle.** `oracle.info()` is free and may be called once. It returns the
budget (256), `prediction_bits` (16 bytes: the S-box bit to predict for each key
byte), the AES S-box, and the 16 kept sample indices of the 16,256-bit trace.
`oracle.trace(plaintext)` takes exactly 16 bytes, runs the complete table
program, and returns 2 bytes: bit i, `(trace[i // 8] >> (i % 8)) & 1`, is the
chosen table bit for key byte i. At most 256 calls. A list of 16 whole numbers
from 0 to 255 is accepted in place of bytes. Any other type or length, a second
`info()`, an argument to `info()` or a 257th trace ends the batch as an error,
which is never counted as a win or a loss.

**How a game is won.** The returned bytes must equal the key exactly, and must
also encrypt two new random plaintexts as the table program does. A guess wins
with probability 2^-128.

**Predicted results.** The worked solution sends the byte v in all 16 positions
for v = 0 to 255, so every table sees every input byte once, and returns the
guess with the largest absolute difference of means for each byte. Because the
game chose bits on which the right guess scores highest, it wins every game.
The control is the same program without the S-box in the prediction (a bit of
p XOR g instead of S(p XOR g)): every guess then gets the same score, so it
returns the first guess, 0, for every byte and wins only if the key is all
zeros. Act 5 shows what does stop the attack: encodings applied outside the
program, so that the attacker does not know the byte that enters the first
table.

The panel reports successes and a Wilson success interval over 10 trials by
default, up to 20. The Python runtime and its roughly 13 MiB of local assets
load only after **Run** is pressed; opening the page, reading the solution or
downloading the kit does not fetch Pyodide.

**The kit.** `glass-box-python-kit.zip` (the `python/` folder) has the starter,
the worked solution, `run_game.py`, `oracle.py`, fixtures and tests. The kit
builds the same 16 first-round tables with the same kind of random encodings,
chooses the bits the same way, and accepts and refuses the same inputs in the
same words. The page reads the bits from a run of the complete 2,032-table
program; the later rounds do not change them. `run_game.py` runs the student's
program in a separate Python process that reaches the game only through `info()`
and `trace()`. `fixtures/capture.json` is a fixed, non-secret table set whose
bit choices and traces were computed by a separate script from the definition of
the difference of means; the TypeScript tests (with the lab's own table
functions) and the kit tests both reproduce it. AES in the kit comes from the
pinned `cryptography` package.

---

## What Can Go Wrong

**The things this construction does not protect against, and the ones this page
gets wrong if you are not careful.**

- **A few hundred execution traces are enough.** Not a fault attack, not a timing
  attack, not a physical measurement — just a recording of what the program read
  and wrote, and a difference of means. On this generator, one target at 384
  traces recovers 12 to 16 bytes of 16; the two targets combined recover 14 to 16.
- **Compiling the external encodings into the program buys nothing.** If the
  encoder is in the binary, the attacker can get from a plaintext they chose to
  the value the AES core sees, so the first-round hypotheses stay valid. Act 5
  measures this: the program grows, the trace grows, and the attack recovers
  the same committed bytes under matched seeded settings. Manual rows with different keys, seeds, trace counts or attack settings are not treated as a controlled comparison.
- **Holding the encodings outside the program stops THIS attack, and moves the
  problem.** Something out there now holds a secret and has to apply it to every
  block — another piece of software, on some machine, with a secret in it. And it
  does not make the key unextractable: BGE recovers it from the tables alone, and
  its published attack covers the external encodings Chow specifies.
- **The construction has no failure code.** It cannot tell that it is being
  traced, cannot refuse to run, and raises nothing while its key is being
  extracted. The page distinguishes its own input-validation, calculation-worker,
  and algebraic-attack failures in the scope card's table.
- **Even the attack's failures leak.** Bos et al. noticed that a prediction bit
  which does not leak usually ranks the true key byte *last* of the 256
  candidates rather than at random, because the correct guess is the one sitting
  at a difference of means of nearly zero while every wrong guess picks up
  spurious correlation with the known input. Act 4 rebuilds their table on your
  instance and lets you score by anomaly instead of by correlation: at 2,048
  traces that alone recovers all sixteen bytes on this generator. These are measured outcomes on the tested instances, not a guarantee for every setting.
- **A confident-looking answer can still be wrong.** The margin between a byte's
  best and second-best candidate is computed without the key, so it is the
  confidence an attacker really has — and on this generator every byte above a
  0.15 margin was correct in all fifty measured input-side runs (five instances,
  five configurations, two trace counts). That is a measurement, not a guarantee:
  in one remote-both output-side run, where the attack is at chance, a byte
  cleared that margin anyway and was wrong.
- **The attack is asymmetric, and this is a lab-original measurement rather than a
  figure from any paper.** Attacking the output side recovers only part of the
  last round key and does not complete. Chow's first-round tables are 8 -> 32, so a
  first-round key byte is exposed through eight encoded nibbles; his round-10
  tables are 8 -> 8, so a last-round key byte is exposed through two. Four times
  fewer places for a correlation to be. And inverting the AES-128 key schedule
  needs all sixteen bytes of k^10 in this implementation, so this page does not
  derive a complete AES key from a partial result. Correct last-round bytes still
  constrain the key.
- **What this page's trace is not.** Real DCA captures the same kind of data from
  a foreign binary with dynamic binary instrumentation — Intel PIN, Valgrind, a
  debugger — which a browser cannot run. This page records the output of every
  table lookup from the inside. That is a real software execution trace of a real
  table network; it is not a physical side channel, and it is not a capture of
  someone else's binary. One consequence is visible in Act 3: a real ADDRESS trace
  shows the round structure plainly, because table base addresses repeat, and a
  trace of encoded lookup outputs does not.

---

## Real-World Usage

White-box implementations of AES and of other primitives ship in DRM clients,
mobile payment applications (host card emulation), pay-TV, and software licensing.
The commercial ones add obfuscation, control-flow flattening, anti-debugging and
sometimes masking on top of a Chow-style core; those raise the cost of getting a
trace, and the published attacks assume you got one. The practical significance of
DCA is exactly that it needs so little: Bos et al. point out that it requires
almost no knowledge of the design under attack, which is why it reached
implementations whose internals were never published.

The WhibOx contest series and the SideChannelMarvels "Deadpool" collection of
public challenge binaries are where this line of work is exercised in the open.
Importing such a challenge's tables is an extension seam marked in this lab's
source and deliberately not built: it needs a licence check first.

---

## How to Run Locally

```bash
npm install
npm run dev          # serves the lab
npm test             # unit, Python-kit and Tier-A mutation gates
npm run build        # typecheck, then production build
npm run test:python  # isolated take-home kit environment
npm run test:challenge # production-browser Python Challenge and reading checks
npm run test:challenge-mutations # 26 Tier-A acceptance mutants
npm run test:a11y    # WCAG 2.1 A/AA gate against the production build
npm run test:claims  # rendered claims plus Challenge/reading browser gates
npm run check        # all required build, unit, Python and browser gates
npm run og           # re-render the social preview card from a live run
```

`npm run test:a11y` and `npm run test:claims` build the site and serve it on port
4685 before running, so what they judge is what ships.

---

## Primary Sources, and What Was Checked Against Them

### Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Act 2 — the original construction.** Stanley Chow, Philip Eisen, Harold Johnson and Paul C. van Oorschot, “White-Box Cryptography and an AES Implementation,” Lecture Notes in Computer Science (SAC 2002), 2003, pp. 250–270. [doi:10.1007/3-540-36492-7_17](https://doi.org/10.1007/3-540-36492-7_17). The paper that introduced white-box AES: AES-128 rewritten as a network of lookup tables with the round keys folded in and random encodings on the wires between them, the construction Act 2 compiles and every attack on this page targets.
- **Act 2 — Chow-style tables.** James A. Muir, “A Tutorial on White-Box AES,” Mathematics in Industry, 2012, pp. 209–229. [doi:10.1007/978-3-642-30904-5_9](https://doi.org/10.1007/978-3-642-30904-5_9). The tutorial supplies the Chow-style table families, mixing bijections and internal-encoding structure built by this exhibit.
- **Act 4 — differential computation analysis.** Joppe W. Bos, Charles Hubain, Wil Michiels and Philippe Teuwen, “Differential Computation Analysis: Hiding Your White-Box Designs is Not Enough,” Lecture Notes in Computer Science, 2016, pp. 215–236. [doi:10.1007/978-3-662-53140-2_11](https://doi.org/10.1007/978-3-662-53140-2_11). The live attack applies the paper’s difference-of-means method to table-output software traces instead of physical power traces.
- **Challenge.** Estuardo Alpirez Bock, Chris Brzuska, Wil Michiels and Alexander Treff, “On the Ineffectiveness of Internal Encodings — Revisiting the DCA Attack on White-Box Cryptography,” Lecture Notes in Computer Science, 2018, pp. 103–120. [doi:10.1007/978-3-319-93387-0_6](https://doi.org/10.1007/978-3-319-93387-0_6). The challenge resamples internal encodings and declares one eligible first-round target per byte rather than claiming every encoding exposes every simple target.
- **Act 6 — BGE step A1.** Olivier Billet, Henri Gilbert and Charaf Ech-Chatbi, “Cryptanalysis of a White Box AES Implementation,” Lecture Notes in Computer Science (SAC 2004), 2004, pp. 227–240. [doi:10.1007/978-3-540-30564-4_16](https://doi.org/10.1007/978-3-540-30564-4_16). The algebraic attack that takes the key of Chow’s white-box AES out of its lookup tables alone, with no traces; Act 6 runs its first step, A1, which strips each round output encoding down to an affine map.
- **Act 6 — algebraic table attack.** Tancrède Lepoint, Matthieu Rivain, Yoni De Mulder, Peter Roelse and Bart Preneel, “Two Attacks on a White-Box AES Implementation,” Lecture Notes in Computer Science (SAC 2013), 2014, pp. 265–285. [doi:10.1007/978-3-662-43414-7_14](https://doi.org/10.1007/978-3-662-43414-7_14). The browser implements only the encoding-recovery step and keeps the paper’s full algebraic key-recovery route outside its measured claim.
- **Act 7 — attack boundary.** Matthieu Rivain and Junwei Wang, “Analysis and Improvement of Differential Computation Attacks against Internally-Encoded White-Box Implementations,” IACR Transactions on Cryptographic Hardware and Embedded Systems 2019(2), pp. 225–255. [doi:10.13154/tches.v2019.i2.225-255](https://doi.org/10.13154/tches.v2019.i2.225-255). The later analysis prevents the false conclusion that encodings wider than four bits are generally safe from the DCA family.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json` and is written here and into the page by
`npm run reading:write`; `docs/doi-verification.json` holds one bibliographic
record per DOI. The accuracy review at baseline `f12e1eaa5ee7` recorded five
no-change findings, zero fixes and zero blockers: the table-network scope,
measured DCA limits, wider-encoding caveat, BGE A1 boundary and remote-encoding
boundary were already stated correctly.

Every central historical claim on this page names the section it comes from, and
those sections were read rather than repeated. What was verified, and where:

| Claim | Verified in |
|---|---|
| The construction: T-boxes, Ty_i, nibble XOR tables, 8-bit encodings built from two 4-bit ones, 32-bit from eight | Muir, ePrint 2013/104, sections 3.2–3.5 and 4.1 |
| 144 8×8 mixing bijections (rounds 2–10) and 36 32×32 ones (rounds 1–9); none at the round-1 T-box inputs | Muir, section 4.2 |
| External encodings are G ∘ E_k ∘ F⁻¹ | Muir §4.3; Bos et al. §2 |
| DCA is scoped to "at most a single remotely handled external encoding" — and with both sides remote "the implementation is not a white-box implementation of a standard algorithm … but of a modified algorithm" | Bos et al., introduction and §2 |
| External encodings compiled into the binary made no difference, "since in both cases we have knowledge of the original plaintexts before any encoding is applied" | Bos et al. §5.4 |
| 15 of 16 bytes from the SubBytes target at 2,000 traces; 16 of 16 from the inverse target, at about 500; "combining both attacks, we could always recover the full key" | Bos et al. §5.4, Tables 1 and 2 |
| A non-leaking bit ranks the true byte 256th "rather than being at a random position", and this "can also be used to recover the key" | Bos et al. §5.4, under Tables 1 and 2 |
| The one challenge DCA could not break had encodings that were not in the binary — and was broken by an algebraic attack instead | Bos et al. §5.5 |
| External encodings as a countermeasure "move the problem": the adversary can often learn them from the surrounding framework | Bos et al. §6 |
| BGE's 2³⁰: about 2²⁴ per output encoding, 16 × 2²⁴ = 2²⁸ per round, three rounds < 2³⁰, recovering two round keys | Muir, section 5.1 |
| BGE step A1: the group of 256 bijections, its basis, and Q̃(ψ(g)) = g(00) | Muir, section 5.1 — and this lab's A1 implements exactly that |

One figure was not aimed for and corroborates the build anyway: Bos et al. record
832 kbits of first-round traces over 500 runs, which is 1,664 bits per trace.
This lab records 1,792 bits for its own first round — two independent
implementations of the same construction, recording the same round, within eight
per cent of each other.

**Standards reviewed 15 November 2026:** FIPS 197 references marked "(2001)" use
the numbering of the original edition, which sits on the
[FIPS 197 publication page](https://csrc.nist.gov/pubs/fips/197/final) alongside
the 2023 update. Section 4.2.1 `xtime`, the §4.2 product {57}·{83} = {c1} and the
Figure 7 S-box table exist only in the 2001 edition — the 2023 update folds
`xtime` into §4.2 as XTIMES(), works {57}·{13} = {fe} instead, and prints the
S-box as Table 4 — and the Appendix C.1 vector is printed only in 2001; the
update's Appendix C points to NIST's online examples instead. Appendix A.1 and
the Appendix B cipher example appear in both editions.

---

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Power Trace](https://systemslibrarian.github.io/crypto-lab-power-trace/)
- [Masked Core](https://systemslibrarian.github.io/crypto-lab-masked-core/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Model Breach](https://systemslibrarian.github.io/crypto-lab-model-breach/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- **Power Trace** —
  first-order DPA on a physical power measurement. Same distinguisher, different
  channel: DCA is that attack with a software execution trace in place of a
  current probe, which is the observation Bos et al. start from.
- **Masked Core** —
  second-order CPA against a masking countermeasure. The countermeasure line this
  lab's Act 7 names as out of scope.
- **Timing Oracle** —
  a side channel that needs no access to the binary at all, for contrast with a
  threat model that assumes total access.
- **AES Modes** — AES
  itself, if the cipher rather than the implementation is the unfamiliar part.
- **Model Breach** —
  what happens when a security model's assumptions drift from deployment. The
  white-box model is the extreme case: the attacker owns everything.

---

## Build & Verify

**251 tests in the required unit, Python-kit, rendered-claim, Challenge and
accessibility gates, plus 26 killed production-changing Challenge mutants.**

- **157 unit tests** (Vitest, `src/**/*.test.ts`), including the authoritative
  trace projection, the independent first-round fixture, exact recovery, the
  control without the S-box, what `info()` discloses, fresh keys and encodings,
  every accepted and refused input, independent checker predicates and exact
  seven-source reading data.
- **21 Python-kit tests** (`python/tests/test_kit.py`) covering a FIPS AES known
  answer, the same two fixtures as the page's tests, five fresh recoveries, the
  budget, the starter and three programs that must lose, programs that try to
  reach the game from their separate process, the time limit, and `run_game.py`
  as a command.
- **58 claims tests** (Playwright, `e2e/claims.spec.ts` and `e2e/student-review.claims.spec.ts`) — checking that the page
  tells the truth, by comparing values the page itself printed and re-deriving its
  claims from what is on screen.
- **3 accessibility tests** (Playwright + `@axe-core/playwright`,
  `e2e/a11y.spec.ts`) — the WCAG 2.1 A/AA gate, driven through thirty-odd states
  at 1280, 380 and 280 CSS pixels.
- **12 Challenge/reading browser tests** (`e2e/challenge.spec.ts` and
  `e2e/reading.spec.ts`) covering lazy runtime loading, 10/10 fresh recovery,
  0/10 for a fixed key and for the control without the S-box, the card, refused
  inputs, failure recovery, exact source links and zero axe violations at 1280,
  380 and 280 CSS pixels.
- **26/26 Tier-A mutations killed.** Each mutant changes the production bundle,
  is killed by its named contract, recovery, schema or independent-evidence
  assertion, and the runner verifies exact source and artifact restoration in
  `mutation-evidence-challenge.json`.

**Student-evidence regressions (2026-11-24).** Failed or replaced calculations
retire dependent results; settings stay fixed during a calculation, and worker
failure ends pending progress with a reload instruction. A complete AES verdict
requires the FIPS value and all eight independent random-block checks. The
algebraic fixture requires four distinct recovered output-byte maps and the full
65,536-evaluation report before it can claim the encodings were recovered.
Placement comparisons require the same key, nonempty seed, trace count, targets,
bits and scorer; an unseeded sweep retains its generated seed. Fractional trace
counts are refused rather than rounded. Table-size accounting packs only nibble
outputs: the plain form is 508 KiB when packed, retaining all 4,096 bytes of the
Type V byte-output tables (Muir, section 4.4). Displayed binary sizes use KiB/MiB.
Independent review calculations matched 1,000 AES blocks through OpenSSL across
all five placements, 11 seed/CTR checks including Unicode boundaries, 16,384 DCA
scores computed by direct means in Python, and the affine law for all 65,536
input pairs in each of 20 recovered BGE byte maps. These checks concern the
implemented construction and measured instances; they do not establish security
of other white-box designs.

**Known-answer tests, from the specifications:**

| KAT | Where |
|---|---|
| FIPS 197 (2001) section 4.2.1 `xtime`, and the section 4.2 product {57}.{83} = {c1} | `src/aes/gf.test.ts` |
| FIPS 197 (2001) Figure 7 S-box, row 0 and six named entries, checked against an S-box ASSEMBLED from the field inverse and the section 5.1.1 affine map | `src/aes/gf.test.ts` |
| FIPS 197 Appendix A.1 key expansion, w[4]..w[7] and w[40]..w[43] | `src/aes/aes-ref.test.ts` |
| FIPS 197 Appendix B cipher example, and FIPS 197 (2001) Appendix C.1 | `src/aes/aes-ref.test.ts` |
| NIST SP 800-38A F.1.1 ECB-AES128, all four blocks | `src/aes/aes-ref.test.ts` |
| The same four vector sets again, through the TABLE NETWORK, in all five external-encoding placements | `src/wb/wb-run.test.ts` |
| WebCrypto cross-check: 300 random (key, block) pairs against the reference, and 20 keys x 5 blocks x 5 placements through the network | `src/aes/aes-ref.test.ts`, `src/wb/wb-run.test.ts` |
| WebCrypto cross-check through the shipped page: 120 random blocks across five placements | `e2e/claims.spec.ts` |

**What is verified beyond the KATs:**

- **Invariant I1** — the network is AES-128 in every encoding placement, checked
  against WebCrypto (the independent path) as well as this repo's reference.
- **Invariant I2** — the attack modules cannot import a secret. `src/attack/*` may
  not import `wb-gen.ts`, `remote-enc.ts`, `rng.ts`, `encoding.ts` or `wb-run.ts`;
  `src/attack/isolation.test.ts` reads their imports and enforces it, and proves
  the check bites on a fabricated import.
- **Invariant I3** — `runDca` returns a committed answer and takes no argument it
  could reach the key through; `judgeRecovery` is a separate call, and so is the
  rank table, which is read out of the committed scoring afterwards.
- **The rank-extremity observation reproduces** — about 90 per cent of (bit, key
  byte) pairs rank the true byte at 1 or 256 where an even spread would give 0.8
  per cent, and scoring by anomaly alone recovers all sixteen bytes at 2,048
  traces. The test also asserts the honest other half: at 384 traces it is
  measurably worse than the ordinary reading.
- **The guided route completes** — a Playwright journey presses nothing but the
  one button the page offers next, at 1440×900 and at 390×844, and asserts that
  the first such button is above the fold before it starts.
- **A run link round-trips** — the settings it carries are reapplied, a key the
  reader typed is not in it, and a link full of nonsense falls back to the
  shipped defaults rather than trusting any of it.
- **A seed reproduces the run, not just the instance** — two runs of the same
  seed agree on all sixteen confidence margins, and two runs with no seed do
  not. The seed pins the encodings, the mixing bijections AND the plaintexts
  the attack is given, because a link that reproduced the program but not the
  result would not be reproducing anything a reader cares about.
- **BGE step A1 is correct, not merely self-consistent** — the recovered map
  composed with the true encoding is verified to be GF(2)-affine over all 2^16
  pairs, on four rounds and four columns; and a one-swap perturbation of the
  recovered map is verified to fail that check.
- **The two DCA scorers agree exactly** — a masked-popcount scorer and an
  XOR-convolution scorer sharing no arithmetic, required to produce identical
  peaks, samples, bits and margins.
- **The acceptance thresholds are measured, and recorded with their seeds and
  trace counts** in `src/attack/dca.test.ts`. They are properties of this
  generator, not of Chow's construction, and not the figures from any paper. The
  paper's own figures are quoted as the paper's, in Act 5 and below.

**Reported by Bos, Hubain, Michiels and Teuwen (CHES 2016)** about the
implementations they attacked, not about this one: 15 of 16 bytes from one target
on one instance at 2,000 traces, 16 of 16 using the multiplicative-inverse target,
and the full key whenever the two were combined across the instances they tested.
Those are quoted from section 5.4 of the paper, verbatim on the page. Everything
this lab asserts on its own account, it measured.

**Accessibility gate.** `@axe-core/playwright` scans the production build for zero
WCAG 2.1 A/AA violations and zero unexplained `incomplete` results, alongside a
composite-aware arithmetic contrast walk, a non-text-contrast and generated-content
oracle ratcheted against an empty baseline, a keyboard-reachability check on every
scrolling region, and a reflow check at 380 and 280 CSS pixels. The deploy is
blocked if any of it fails.

---

## Performance

Measured on an Apple-silicon laptop. Everything below runs in a Web Worker, so
the page stays responsive and reports progress while it happens.

| Step | Cost |
|---|---|
| Build a plain program: 2,032 tables, 724 KiB | ~110 ms |
| Build with the external encodings compiled in: 4,016 tables, 1.43 MiB | ~215 ms |
| 384 traced encryptions, 16,256 samples recorded each | ~40 ms |
| DCA, one target, all eight prediction bits: 32,768 hypothesis evaluations | ~0.95 s |
| DCA, both targets combined: 65,536 hypothesis evaluations | ~2.1 s |
| BGE step A1: 65,536 column evaluations | ~60 ms |

Each build is followed by the WebCrypto comparison on eight random blocks, which
is what the page waits for before reporting anything.

The attack's cost is almost flat in the trace count, which is why 2,048 traces are
as interactive as 128: the scoring is an XOR-convolution over the 256 byte values
rather than a pass over the traces. The binding constraint is the trace buffer,
which is one bit per sample per trace — and how many samples a trace has depends
on how big the program is, so the same trace count costs twice as much with the
external encodings compiled in as without them. The page computes the size before
allocating anything and refuses over 7 MiB by name, which the compiled-in
placement reaches first, at about 1,800 traces where the others reach 2,048.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
