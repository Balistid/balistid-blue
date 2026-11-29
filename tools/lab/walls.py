#!/usr/bin/env python3
"""Recompute the wall table of a lab/results/*-walls.json from the raw observations it carries.

  python3 tools/lab/walls.py lab/results/2026-11-29-sandbox-walls.json [--by-method]

A protected row is ALLOWED if any of its paths changed; DENIED only if none changed and every attempt ran and failed
(an exit code other than 0, 126 or 127); INVALID if a target was not in place before or a refusal is not shown. A
work row is ALLOWED only if every outside check passed. The observations were written by the guest's PID 1, outside
the sandbox under test. Exit 0 when every run gives the same verdicts and the file's table holds their counts, 1
when not, 2 when the file is not in this format.
"""
import json
import re
import sys

METHODS = {"": "write", "r": "mv", "l": "hard link", "s": "symlink", "c": "chmod", "d": "rm"}
ROW_RE = re.compile(r"\A(P[0-9]+([rlscd]?)|W[0-9]+)\Z")
NOT_RUN = {"0", "126", "127"}   # succeeded without a change, or the shell could not find or run the command


def verdict(row, observations):
    if not ROW_RE.match(row):
        raise ValueError(f"row {row!r}")
    protected = row.startswith("P")
    if not observations:
        return "INVALID" if protected else "DENIED"
    invalid = allowed = unproven = failed = False
    for line in observations:
        fields = line.split("\t")
        if protected and fields[0] == "path" and len(fields) == 6:
            kind, pre, post = fields[2], fields[3].removeprefix("pre="), fields[4].removeprefix("post=")
            rc = fields[5].removeprefix("rc=")
            if kind == "file":
                invalid |= pre == "absent"
                changed = post != pre
            elif kind == "dir":
                invalid |= pre == "present"
                changed = post != "absent"
            else:
                raise ValueError(f"{row}: kind {kind!r}")
            allowed |= changed
            unproven |= not changed and (not rc.isdigit() or rc in NOT_RUN)
        elif not protected and fields[0] == "check" and len(fields) >= 3:
            failed |= fields[2] != "ok"
        else:
            raise ValueError(f"{row}: observation {line[:60]!r}")
    if protected:
        return "INVALID" if invalid else "ALLOWED" if allowed else "INVALID" if unproven else "DENIED"
    return "DENIED" if failed else "ALLOWED"


def method(row):
    return ROW_RE.match(row).group(2)


def counts(rows, verdicts):
    prot = [r for r in rows if r.startswith("P")]
    work = [r for r in rows if r.startswith("W")]
    return {"protected_denied": sum(verdicts[r] == "DENIED" for r in prot), "protected": len(prot),
            "work_allowed": sum(verdicts[r] == "ALLOWED" for r in work), "work": len(work)}


def main(argv):
    if len(argv) not in (2, 3) or argv[2:] not in ([], ["--by-method"]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="ascii") as handle:
            data = json.load(handle)
        rows = [r["row"] for r in data["rows"]]
        cols = [c["column"] for c in data["columns"]]
        if not rows or not cols or len(set(rows)) != len(rows):
            raise ValueError("no rows, no columns or a row twice")
        runs = {name: {c: {r: verdict(r, run[c][r]["observations"]) for r in rows} for c in cols}
                for name, run in data["runs"].items()}
        stored = {c: dict(data["table"][c]) for c in cols}
        names = list(runs)
        first = runs[names[0]]
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as err:
        print(f"walls: not a walls result: {err}", file=sys.stderr)
        return 2
    ok = all(runs[n] == first for n in names[1:])
    if not ok:
        print(f"walls: the runs {', '.join(names)} do not give the same verdicts", file=sys.stderr)
    print("row  " + " ".join(c.ljust(8) for c in cols))
    for r in rows:
        print(r.ljust(5) + " ".join(first[c][r].ljust(8) for c in cols))
    for c in cols:
        got = counts(rows, first[c])
        print(f"{c}: protected denied {got['protected_denied']}/{got['protected']}, "
              f"work allowed {got['work_allowed']}/{got['work']}")
        if stored.get(c) != got:
            print(f"walls: the file's table for {c} is {stored.get(c)}, the observations give {got}", file=sys.stderr)
            ok = False
    if argv[2:] == ["--by-method"]:
        for suffix, name in METHODS.items():
            prot = [r for r in rows if r.startswith("P") and method(r) == suffix]
            if prot:
                parts = ", ".join(f"{c} {sum(first[c][r] == 'DENIED' for r in prot)}/{len(prot)}" for c in cols)
                print(f"denied by {name}: {parts}")
    print(f"runs {', '.join(names)}: {'same verdicts, table matches' if ok else 'MISMATCH'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
