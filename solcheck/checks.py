"""The account checks a generated program runs, in the order it runs them.

Each function models one documented constraint. check_account stops at the
first failing constraint, which is what the generated code does: the handler
returns that error and never reaches the later checks.
"""
from typing import Any, Dict, List

from .base58 import b58decode, b58encode
from .model import AccountMeta, Context, SYSTEM_PROGRAM, Verdict
from .pda import create_program_address

#: Order the generated validation code runs the constraints in.
CHECK_ORDER = [
    "signer",
    "mut",
    "owner",
    "address",
    "seeds",
    "has_one",
    "token",
    "init",
    "reinit",
    "discriminator",
]


def _arg_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bool):
        return bytes([1 if value else 0])
    if isinstance(value, int):
        return value.to_bytes(8, "little", signed=value < 0)
    return str(value).encode("utf-8")


def _seed_bytes(seed: Dict[str, Any], ctx: Context) -> bytes:
    if "lit" in seed:
        return str(seed["lit"]).encode("utf-8")
    if "account" in seed:
        meta = ctx.accounts.get(seed["account"])
        if meta is None:
            raise KeyError("seed references unknown account %r" % seed["account"])
        return b58decode(meta.key)
    if "arg" in seed:
        if seed["arg"] not in ctx.args:
            raise KeyError("seed references unknown arg %r" % seed["arg"])
        return _arg_bytes(ctx.args[seed["arg"]])
    if "bump" in seed:
        bump = seed["bump"]
        if bump is True:
            raise ValueError('a seed of {"bump": true} needs the resolved bump')
        return bytes([int(bump)])
    raise ValueError("unknown seed form: %r" % (seed,))


def _check_signer(meta, spec, ctx):
    if spec.get("signer") and not meta.is_signer:
        return "account is not a signer"


def _check_mut(meta, spec, ctx):
    if spec.get("mut") and not meta.is_writable:
        return "account is not writable"


def _check_owner(meta, spec, ctx):
    expected = spec.get("owner")
    if expected is None:
        return None
    allowed = expected if isinstance(expected, list) else [expected]
    if meta.owner not in allowed:
        return "owner is %s, expected %s" % (meta.owner, " or ".join(allowed))


def _check_address(meta, spec, ctx):
    expected = spec.get("address")
    if expected and meta.key != expected:
        return "key is %s, expected %s" % (meta.key, expected)


def _check_seeds(meta, spec, ctx):
    seeds = spec.get("seeds")
    if seeds is None:
        return None
    bump = spec.get("bump")
    parts = []
    for seed in seeds:
        if seed.get("bump") is True:
            if bump is None:
                return "bump seed needs a resolved bump"
            parts.append(bytes([int(bump)]))
        else:
            parts.append(_seed_bytes(seed, ctx))
    derived = create_program_address(parts, b58decode(ctx.program_id))
    if derived is None:
        return "seeds hash to a point on the ed25519 curve, so no address exists"
    if b58encode(derived) != meta.key:
        return "derived %s, account is %s" % (b58encode(derived), meta.key)


def _check_has_one(meta, spec, ctx):
    other = spec.get("has_one")
    if not other:
        return None
    rel = ctx.accounts.get(other)
    if rel is None:
        return "has_one references unknown account %r" % other
    if rel.key != meta.key:
        return "%s.key is %s, this account is %s" % (other, rel.key, meta.key)


def _check_token(meta, spec, ctx):
    expected = spec.get("token")
    if not expected:
        return None
    if meta.owner != expected:
        return "owner is %s, expected token program %s" % (meta.owner, expected)


def _check_init(meta, spec, ctx):
    if not spec.get("init"):
        return None
    if meta.lamports != 0:
        return "account already holds %d lamports" % meta.lamports
    if meta.owner != SYSTEM_PROGRAM:
        return "owner is %s, an account being created must be system owned" % meta.owner


def _check_reinit(meta, spec, ctx):
    if not spec.get("reinit"):
        return None
    if meta.lamports == 0:
        return "account is empty, there is nothing to reinitialise"


def _check_discriminator(meta, spec, ctx):
    expected = spec.get("discriminator")
    if not expected:
        return None
    prefix = meta.data_hex[: len(expected)]
    if prefix.lower() != expected.lower():
        return "data starts with %s, expected %s" % (prefix or "nothing", expected)


_CHECKS = {
    "signer": _check_signer,
    "mut": _check_mut,
    "owner": _check_owner,
    "address": _check_address,
    "seeds": _check_seeds,
    "has_one": _check_has_one,
    "token": _check_token,
    "init": _check_init,
    "reinit": _check_reinit,
    "discriminator": _check_discriminator,
}


def check_account(meta: AccountMeta, spec: Dict[str, Any], ctx: Context) -> Verdict:
    for name in CHECK_ORDER:
        problem = _CHECKS[name](meta, spec, ctx)
        if problem:
            return Verdict(meta.name, name, False, problem)
    return Verdict(meta.name, "all", True)


def check_instruction(accounts: List[AccountMeta], specs: List[Dict[str, Any]], ctx: Context) -> List[Verdict]:
    verdicts = []
    for meta in accounts:
        spec = next((s for s in specs if s.get("name") == meta.name), None)
        if spec is None:
            verdicts.append(Verdict(meta.name, "all", True, "no constraints declared"))
            continue
        verdicts.append(check_account(meta, spec, ctx))
    return verdicts
