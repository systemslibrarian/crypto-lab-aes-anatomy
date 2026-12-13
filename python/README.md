# AES Anatomy Python kit

Install the one required AES dependency, then run the starter or the published
solution against the same chosen-location fault contract as the browser:

```bash
python3 -m pip install cryptography
python3 run_game.py starters/recover.py --trials 10
python3 run_game.py solutions/dfa_recover.py --trials 10
python3 -m unittest discover -s tests -v
```

`recover(oracle) -> bytes` must return the exact 16-byte AES-128 master key.
`info(None)` returns a copied known plaintext and the declared row-zero fault
model. `fault(column)` accepts columns 0 through 3 exactly twice per column and
returns copied correct and faulty ciphertext bytes. The nonzero fault values,
sampled key and held-out verification block stay private.

Each trial samples fresh state. The kit delegates every AES block encryption to
`cryptography`; `oracle.py` implements only the published AES-128 schedule
recurrence and last-round differential needed to construct this internal-fault
teaching oracle. It does not provide a hand-written AES encryption routine.

The helpers in scope are `hex`, the built-in `bytes`, `xor`, `blocks`, `concat`,
`equal`, `complement` and `fill`. Do not use this fault harness or the browser
lab as production cryptographic code.
