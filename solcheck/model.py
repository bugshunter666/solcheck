"""Input model: one account meta plus the constraints declared for it."""
from dataclasses import dataclass, field
from typing import Any, Dict

SYSTEM_PROGRAM = "11111111111111111111111111111111"


@dataclass
class AccountMeta:
    name: str
    key: str
    is_signer: bool = False
    is_writable: bool = False
    owner: str = SYSTEM_PROGRAM
    lamports: int = 0
    data_hex: str = ""


@dataclass
class Context:
    program_id: str
    accounts: Dict[str, AccountMeta] = field(default_factory=dict)
    args: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Verdict:
    account: str
    constraint: str
    ok: bool
    detail: str = ""

    def __str__(self) -> str:
        mark = "ok  " if self.ok else "FAIL"
        return "%s %-10s %-14s %s" % (mark, self.account, self.constraint, self.detail)
