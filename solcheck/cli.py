"""Command line entry point: diagnose one instruction against its constraints."""
import argparse
import json
import sys

from .checks import check_instruction
from .model import AccountMeta, Context


def load(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def build(data):
    metas = [AccountMeta(**item) for item in data.get("accounts", [])]
    ctx = Context(
        program_id=data["program_id"],
        accounts={m.name: m for m in metas},
        args=data.get("args", {}),
    )
    return metas, data.get("constraints", []), ctx


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="solcheck",
        description="Show which account constraint an instruction breaks, and why.",
    )
    parser.add_argument("instruction", help="path to an instruction JSON file")
    parser.add_argument("--quiet", action="store_true", help="only print failures")
    args = parser.parse_args(argv)

    data = load(args.instruction)
    metas, specs, ctx = build(data)
    verdicts = check_instruction(metas, specs, ctx)

    failed = [v for v in verdicts if not v.ok]
    print("instruction: %s" % data.get("instruction", args.instruction))
    for verdict in verdicts:
        if args.quiet and verdict.ok:
            continue
        print("  %s" % verdict)
    print("%d accounts, %d failing" % (len(verdicts), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
