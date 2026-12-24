import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from solcheck.base58 import b58decode, b58encode
from solcheck.checks import check_account, check_instruction
from solcheck.model import AccountMeta, Context
from solcheck.pda import create_program_address, find_program_address, is_on_curve

PROGRAM = b58encode(bytes(range(32)))
AUTHORITY = b58encode(bytes(range(32, 64)))
OTHER = b58encode(bytes(range(64, 96)))
TOKEN = b58encode(bytes(range(96, 128)))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VAULT, BUMP = find_program_address([b"vault", bytes(range(32, 64))], bytes(range(32)))


def ctx(accounts, args=None):
    metas = {a.name: a for a in accounts}
    return Context(program_id=PROGRAM, accounts=metas, args=args or {})


class Base58Tests(unittest.TestCase):
    def test_roundtrip(self):
        raw = bytes(range(32))
        self.assertEqual(b58decode(b58encode(raw)), raw)

    def test_leading_zero_bytes_survive(self):
        raw = b"\x00\x00\x01\x02"
        self.assertTrue(b58encode(raw).startswith("11"))
        self.assertEqual(b58decode(b58encode(raw)), raw)

    def test_rejects_non_base58_characters(self):
        with self.assertRaises(ValueError):
            b58decode("0OIl")


class PdaTests(unittest.TestCase):
    def test_create_program_address_is_deterministic(self):
        first = create_program_address([b"vault"], bytes(range(32)))
        second = create_program_address([b"vault"], bytes(range(32)))
        self.assertEqual(first, second)

    def test_find_program_address_is_off_curve(self):
        address, bump = find_program_address([b"vault"], bytes(range(32)))
        self.assertTrue(0 <= bump <= 255)
        self.assertFalse(is_on_curve(b58decode(address)))

    def test_address_depends_on_program_id(self):
        one = find_program_address([b"vault"], bytes(range(32)))[0]
        two = find_program_address([b"vault"], bytes(range(64, 96)))[0]
        self.assertNotEqual(one, two)

    def test_seed_longer_than_32_bytes_is_rejected(self):
        with self.assertRaises(ValueError):
            create_program_address([b"x" * 33], bytes(range(32)))


class ConstraintTests(unittest.TestCase):
    def test_signer_constraint_fails(self):
        meta = AccountMeta("authority", AUTHORITY, is_signer=False)
        verdict = check_account(meta, {"name": "authority", "signer": True}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "signer")

    def test_signer_constraint_passes(self):
        meta = AccountMeta("authority", AUTHORITY, is_signer=True)
        verdict = check_account(meta, {"name": "authority", "signer": True}, ctx([meta]))
        self.assertTrue(verdict.ok)

    def test_mut_constraint_fails(self):
        meta = AccountMeta("vault", VAULT, is_writable=False)
        verdict = check_account(meta, {"name": "vault", "mut": True}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "mut")

    def test_owner_constraint_fails(self):
        meta = AccountMeta("vault", VAULT, owner=OTHER)
        verdict = check_account(meta, {"name": "vault", "owner": PROGRAM}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "owner")

    def test_owner_constraint_accepts_a_list(self):
        meta = AccountMeta("vault", VAULT, owner=TOKEN)
        verdict = check_account(meta, {"name": "vault", "owner": [PROGRAM, TOKEN]}, ctx([meta]))
        self.assertTrue(verdict.ok)

    def test_address_constraint_fails(self):
        meta = AccountMeta("vault", OTHER)
        verdict = check_account(meta, {"name": "vault", "address": VAULT}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "address")

    def test_seeds_constraint_passes(self):
        authority = AccountMeta("authority", AUTHORITY, is_signer=True)
        meta = AccountMeta("vault", VAULT)
        spec = {"name": "vault", "seeds": [{"lit": "vault"}, {"account": "authority"}, {"bump": True}], "bump": BUMP}
        verdict = check_account(meta, spec, ctx([authority, meta]))
        self.assertTrue(verdict.ok)

    def test_seeds_constraint_catches_the_wrong_account(self):
        authority = AccountMeta("authority", AUTHORITY, is_signer=True)
        meta = AccountMeta("vault", OTHER)
        spec = {"name": "vault", "seeds": [{"lit": "vault"}, {"account": "authority"}, {"bump": True}], "bump": BUMP}
        verdict = check_account(meta, spec, ctx([authority, meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "seeds")
        self.assertIn(VAULT, verdict.detail)

    def test_seeds_without_a_bump_is_reported(self):
        authority = AccountMeta("authority", AUTHORITY)
        meta = AccountMeta("vault", VAULT)
        spec = {"name": "vault", "seeds": [{"lit": "vault"}, {"account": "authority"}, {"bump": True}]}
        verdict = check_account(meta, spec, ctx([authority, meta]))
        self.assertFalse(verdict.ok)
        self.assertIn("bump", verdict.detail)

    def test_has_one_constraint_fails(self):
        owner = AccountMeta("owner", AUTHORITY)
        meta = AccountMeta("vault", VAULT)
        verdict = check_account(meta, {"name": "vault", "has_one": "owner"}, ctx([owner, meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "has_one")

    def test_has_one_constraint_passes(self):
        owner = AccountMeta("owner", VAULT)
        meta = AccountMeta("vault", VAULT)
        verdict = check_account(meta, {"name": "vault", "has_one": "owner"}, ctx([owner, meta]))
        self.assertTrue(verdict.ok)

    def test_token_ownership_fails_for_the_wrong_program(self):
        meta = AccountMeta("vault", VAULT, owner=PROGRAM)
        verdict = check_account(meta, {"name": "vault", "token": TOKEN}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "token")

    def test_init_fails_on_a_funded_account(self):
        meta = AccountMeta("vault", VAULT, lamports=1)
        verdict = check_account(meta, {"name": "vault", "init": True}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "init")

    def test_init_fails_on_an_account_not_owned_by_the_system_program(self):
        meta = AccountMeta("vault", VAULT, owner=PROGRAM)
        verdict = check_account(meta, {"name": "vault", "init": True}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertIn("system owned", verdict.detail)

    def test_reinit_fails_on_an_empty_account(self):
        meta = AccountMeta("vault", VAULT, lamports=0)
        verdict = check_account(meta, {"name": "vault", "reinit": True}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "reinit")

    def test_discriminator_mismatch_fails(self):
        meta = AccountMeta("vault", VAULT, lamports=1, data_hex="deadbeef")
        verdict = check_account(meta, {"name": "vault", "discriminator": "cafebabe"}, ctx([meta]))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.constraint, "discriminator")

    def test_first_failing_constraint_wins(self):
        meta = AccountMeta("authority", AUTHORITY, is_signer=False, owner=OTHER)
        spec = {"name": "authority", "signer": True, "owner": PROGRAM}
        verdict = check_account(meta, spec, ctx([meta]))
        self.assertEqual(verdict.constraint, "signer")

    def test_unconstrained_account_is_reported_ok(self):
        meta = AccountMeta("memo", OTHER)
        verdicts = check_instruction([meta], [], ctx([meta]))
        self.assertTrue(verdicts[0].ok)


class ExampleTests(unittest.TestCase):
    def test_example_passes(self):
        from solcheck.cli import build
        with open(os.path.join(ROOT, "examples", "deposit.json")) as handle:
            data = json.load(handle)
        metas, specs, context = build(data)
        verdicts = check_instruction(metas, specs, context)
        self.assertEqual([v for v in verdicts if not v.ok], [])

    def test_broken_example_exits_non_zero(self):
        path = os.path.join(ROOT, "examples", "broken_deposit.json")
        result = subprocess.run(
            [sys.executable, "-m", "solcheck.cli", path],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL", result.stdout)
        self.assertIn("seeds", result.stdout)


if __name__ == "__main__":
    unittest.main()
