# solcheck

Offline diagnosis of Solana account constraints: give it an instruction's accounts and the
constraints the program declares, and it tells you which account breaks which constraint, and why.

A program that validates accounts fails with an error that names the constraint type, not the account
or the instruction that carried it. `AccountNotInitialized`, `ConstraintSeeds`,
`AccountOwnedByWrongProgram` and `AccountDidNotDeserialize` are all reported as a code, and the
developer then re-derives PDAs and ownership by hand to find out which of the eight accounts in the
instruction was the wrong one. solcheck does that derivation for you, in the order the generated code
runs its checks.

## Usage

```
python3 -m solcheck.cli examples/deposit.json
```

```
instruction: deposit
  ok   authority  all
  ok   vault      all
2 accounts, 0 failing
```

A failing instruction names the constraint and the two values that disagree:

```
python3 -m solcheck.cli examples/broken_deposit.json; echo "exit=$?"
```

```
instruction: deposit with the wrong vault address
  ok   authority  all
  FAIL vault      seeds          derived 34LdYsx9iAx3rAvqAfCcRRQjFvRWxxF6DNmsVQdkcvAG, account is 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin
2 accounts, 1 failing
exit=1
```

The exit code is non-zero when any account fails, so it drops into CI next to your tests.

## The input

```json
{
  "instruction": "deposit",
  "program_id": "<program id, base58>",
  "args": {"amount": 1000},
  "accounts": [
    {"name": "authority", "key": "<key>", "is_signer": true, "is_writable": true},
    {"name": "vault", "key": "<key>", "is_writable": true}
  ],
  "constraints": [
    {"name": "authority", "signer": true, "mut": true},
    {"name": "vault", "mut": true,
     "seeds": [{"lit": "vault"}, {"account": "authority"}, {"bump": true}], "bump": 255}
  ]
}
```

Seed segments are `{"lit": "..."}` for a literal, `{"account": "name"}` for another account's key,
`{"arg": "name"}` for an instruction argument, and `{"bump": true}` for the bump byte. The bump is
resolved by the caller, which is what an off-chain client does before it builds the instruction.

## Constraints modelled

In the order the generated validation code runs them, and it stops at the first failure:

| Constraint | What it checks |
| --- | --- |
| `signer` | the account signed the transaction |
| `mut` | the account is writable |
| `owner` | the account's owner program is the expected one (a list is accepted) |
| `address` | the account key equals a fixed address |
| `seeds` | the seeds and bump derive this exact address, using `create_program_address` |
| `has_one` | the key matches the named account's key |
| `token` | the owner is the expected token program |
| `init` | the account is empty and system owned, so it can be created |
| `reinit` | the account exists, so there is something to reinitialise |
| `discriminator` | the data starts with the expected 8-byte discriminator |

## PDA derivation

`create_program_address` hashes the seeds, the program id and `b"ProgramDerivedAddress"`, and rejects
the result when it lands on the ed25519 curve; `find_program_address` walks the bump from 255 down
until the result is off-curve. Both follow the documented algorithm, including the curve check
(`solcheck/pda.py`). The tests check the invariants: determinism, the address depending on the program
id, the result being off-curve, and a seed longer than 32 bytes being rejected.

## Limits

- The bump is an input. solcheck does not walk bumps for you unless you call `find_program_address`.
- Only the constraints listed above are modelled. Custom handler logic is out of scope.
- Accounts that fail no declared constraint are reported `ok`, not "safe".

## Tests

```
python3 -m unittest discover -s tests
```

27 tests, no dependencies outside the standard library.

## License

MIT
