# Glass Box Python kit

Practise the Glass Box Challenge on your own computer. You write
`def recover(oracle) -> bytes:`: a program that finds the AES-128 key of a
white-box table program from a few hundred traces.

## Start here

You need Python 3.10 or newer. The kit checks answers with AES from the
`cryptography` package, so install it once:

```sh
python3 -m pip install -r requirements.txt
python3 run_game.py starters/recover.py
```

`run_game.py` plays 10 fresh games (choose another number with `--trials 20`)
and prints how many you won, with a 95% Wilson interval, as the page does. The
worked solution is `solutions/difference_of_means.py`; try it only after your
own attempt.

## The game

Every game has a new random AES-128 key and new random internal encodings for
this lab's Chow-style table program, built with no external encodings. In the
first round, key byte i goes into one Type II table. The table looks up
S(p XOR k) for the plaintext byte p and stores the result through a random
mixing bijection and random 4-bit encodings.

For each key byte the game picks one output bit of that byte's first-round
table, and one bit of the S-box output to predict, so that a difference of
means can find the key byte. The game used the key to choose them; in a real
attack you would have to test many samples of the trace yourself. You never see
the key, the tables or the encodings.

Your program gets an `oracle` with two methods and nothing else:

- `oracle.info()` is free, and you may call it at most once. It returns a dict:
  - `trace_budget`: 256, the number of `trace` calls you may make;
  - `plaintext_bytes`: 16; `trace_bytes`: 2;
  - `prediction_bits`: 16 bytes. For key byte i, the bit (0 to 7) of the
    S-box output to predict;
  - `sbox`: the AES S-box as 256 bytes: `info["sbox"][x]` is S(x);
  - `sample_indices`: which of the 16,256 bits of a full trace the game keeps
    (`full_samples_per_trace` and `retained_samples_per_trace` give the two
    sizes). You do not need these numbers for the attack.
- `oracle.trace(plaintext)` takes exactly 16 bytes and returns 2 bytes, which
  hold 16 bits. Bit i belongs to key byte i:
  `(trace[i // 8] >> (i % 8)) & 1`. You may call it at most 256 times.

Return the 16 key bytes as `bytes`, key byte 0 first. A list of 16 whole numbers
from 0 to 255 is accepted in place of bytes, as a plaintext and as the answer.

Before you run, predict: what success rate do you expect from a difference of
means that uses all 256 traces, and what from one that uses only half of them?
For one key byte, how many of the 256 guesses should share the highest score?

## How a game is decided

You win when your 16 bytes are exactly the key. The game also checks that
they encrypt two new random plaintexts as the white-box program does. A
program that guesses the key wins with probability 2^-128.

These end the game as an error, and stop the whole batch, as on the page: a
second `info()` call, an argument to `info()`, a 257th `trace` call, a
plaintext that is not 16 bytes, an answer that is not 16 bytes, an exception in
your program, or more than 4 seconds for one game. An error is never counted as
a win or as a loss. The first broken rule ends the game even when your program
catches the error.

## What is in the kit

- `starters/recover.py`: the program you start from (it prints what `info()`
  and one trace return).
- `solutions/difference_of_means.py`: the worked solution, with comments.
- `run_game.py`: plays the games. Your program runs in a separate Python
  process and reaches the game only through `info()` and `trace()`. The
  helpers that the page puts in scope (`hex`, `xor`, `blocks`, `concat`,
  `equal`, `complement`, `fill`) are in scope here too.
- `oracle.py`: the game. It builds the same 16 first-round tables as the page,
  with the same kind of random encodings, and chooses the bits in the same way.
  The page reads the bits from a run of its complete program of 2,032 tables;
  the later rounds do not change them.
- `labkit/helpers.py`: the helpers above.
- `fixtures/capture.json`: one fixed, non-secret table set with its expected
  bit choices and traces, computed with a separate script.
- `fixtures/decisions.json`: what the game accepts and refuses, and its exact
  words; the page's own tests read the same file.
- `tests/test_kit.py`: the kit's own tests
  (`python3 -m unittest discover -s tests`).

This is a classroom game on this lab's own toy program, not a tool for real
software.
