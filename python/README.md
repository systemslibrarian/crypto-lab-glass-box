# Glass Box Python kit

Implement `def recover(oracle) -> bytes:` in `starters/recover.py`, then run:

```sh
python3 run_game.py starters/recover.py --trials 10
```

Call `oracle.info()` once. It declares a 256-trace budget, the selected
first-round S-box prediction bit for each AES key byte, and the public AES
S-box. `oracle.trace(plaintext)` accepts exactly sixteen chosen plaintext bytes
and returns two packed bytes containing the sixteen selected leakage bits.
Return exactly sixteen AES-128 key bytes.

The included solution submits the complete byte sweep `00…00` through
`ff…ff`, computes the absolute difference of means for all 256 guesses of each
key byte, and returns the unique winner. Every trial samples a fresh key and
fresh eligible leakage channels. The runner checks exact recovery and two
fresh withheld AES plaintext/ciphertext pairs.

The browser Challenge is authoritative: it builds the lab's real Chow-style
table network and takes the declared bits from its production execution trace.
This home kit mirrors the same oracle schema and statistical recovery with fresh
eligible first-round channels; it does not reimplement the browser's 2,032-table
generator. Install its one pinned dependency with
`python3 -m pip install -r requirements.txt`; AES verification is delegated to
`cryptography`, never to a hand-written cipher. This is a teaching attack, not
production cryptography.
