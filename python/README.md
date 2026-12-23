# AES Anatomy Python kit

This kit plays the same fault game as the Challenge tab of the page, on your own
computer. You write `recover(oracle) -> bytes` in a Python file, and
`run_game.py` plays fresh games against it and counts the wins.

## Start here

You need Python 3.10 or newer and the `cryptography` package (the game in
`oracle.py` uses it for every AES block encryption):

```bash
python3 -m pip install cryptography
python3 run_game.py starters/recover.py                 # the starter: 0 wins
python3 run_game.py solutions/dfa_recover.py --trials 20  # the worked solution
python3 -m unittest discover -s tests -v                # the kit's own tests
```

Copy `starters/recover.py`, fill in the `# TODO`, and run your copy the same way.

## The game

AES-128 encrypts a known plaintext with a fresh random key. A fault changes one
byte of the AES state in round 9, just before MixColumns, in row 0 of a column
that you choose. Four bytes of the ciphertext then change.

- `oracle.info(None)` may be called once per game. It returns a dict:
  `plaintext` (16 bytes), `fault_round` (9), `fault_stage`
  (`"before MixColumns"`), `row` (0) and `columns` (4).
- `oracle.fault(column)` takes the column 0, 1, 2 or 3. It returns a dict:
  `column`, `row`, `correct` (the correct ciphertext, 16 bytes) and `faulty`
  (the faulty ciphertext, 16 bytes). Call it exactly twice for every column:
  8 calls in every game. The two faults of a column are two different nonzero
  bytes, and you do not learn them.
- Return exactly 16 bytes: your guess for the AES-128 key.

## How a game is won

You win when you made all eight fault calls **and** your 16 bytes are exactly
the hidden key. The game also checks your key on a fresh held-out block.
With fewer than eight fault calls the game is a loss, even with the right key.
A random 16-byte guess wins with probability 2^-128.

The first broken rule ends the game and the whole batch, even when your
program catches the error, and that game is never counted as a win or a loss.
Broken rules are: a column that is not 0 to 3, a third fault call for one
column, a ninth fault call, a second info call, an answer that is not 16
bytes, an error in your program, or a game that takes longer than 4 seconds.

## What is in the kit

- `oracle.py`: the game. It keeps the key, the fault bytes and the held-out
  block. Its checks and messages are the same as on the page.
- `run_game.py`: runs your program in a separate Python process, as the page
  runs it in a separate worker. Your program gets an `oracle` with `info` and
  `fault` and nothing else. Values cross between the two processes as on the
  page: a `bytearray` answer arrives as bytes, and a whole number such as `1.0`
  arrives as `1`.
- `starters/recover.py`: the starter from the page.
- `solutions/dfa_recover.py`: the worked solution from the page, with comments.
  In a few games in a thousand, one column keeps more than one guess after both
  pairs; the solution then tests each possible key on the known plaintext with
  its own short AES-128 encryption.
- `fixtures/dfa.json`: fault pairs for the FIPS 197 Appendix B key and
  plaintext, which the page's tests and the kit's tests both reproduce.
- `tests/test_kit.py`: the kit's tests.
- `labkit/helpers.py`: the helpers that are in scope on the page: `hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement` and `fill`.

The fault is simulated in software. A win shows that this fault model leaks
the key; it does not mean that AES without faults is broken. Do not use this
code to protect real data.
