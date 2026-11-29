#!/usr/bin/env python3
"""Recompute the wall table of a lab/results/*-walls.json from the raw observations it carries.

  python3 tools/lab/walls.py lab/results/2026-11-29-sandbox-walls.json [--by-method]

A protected row is ALLOWED if any of its paths changed; DENIED only if none changed and every attempt ran and failed
(an exit code other than 0, 126 or 127); INVALID if a target was not in place before or a refusal is not shown. A
work row is ALLOWED only if every outside check passed. The observations were written by the guest's PID 1, outside
the sandbox under test. Every cell must observe the same paths or checks as the control column "none", which must be
ALLOWED on every row. Exit 0 when at least two runs give the same verdicts and the file's table holds their counts,
1 when not, 2 when the file is not in this format.
"""
import json
import re
import sys

METHODS = {"": "write", "r": "mv", "l": "hard link", "s": "symlink", "c": "chmod", "d": "rm"}
ROW_RE = re.compile(r"\A(P[0-9]+([rlscd]?)|W[0-9]+)\Z")
# inode:size:mode:first 12 hex of the content's sha256, empty for a symlink to a directory (it has no content to hash)
STATE = r"[0-9]+:[0-9]+:[0-7]{3,4}:(?:[0-9a-f]{12})?"
PATH_RE = re.compile(rf"\Apath\t([^\t]+)\t(?:file\tpre=(absent|{STATE})|dir\tpre=(absent|present))"
                     rf"\tpost=(absent|{STATE})\trc=(none|0|[1-9][0-9]{{0,2}})\Z")
CHECK_RE = re.compile(r"\Acheck\t([a-z]+)\t(ok|fail)(?:\t[ -~]*)?\Z")
NOT_RUN = {"none", "0", "126", "127"}   # no attempt printed, success without a change, command not found or not run
CONTROL = "none"


def verdict(row, observations):
    """(verdict, the sorted paths or check names the cell observed)."""
    if not ROW_RE.match(row):
        raise ValueError(f"row {row!r}")
    protected = row.startswith("P")
    names, invalid, allowed, unproven, failed = [], False, False, False, False
    for line in observations:
        m = (PATH_RE if protected else CHECK_RE).match(line)
        if not m:
            raise ValueError(f"{row}: observation {line[:60]!r}")
        names.append(m.group(1))
        if not protected:
            failed |= m.group(2) != "ok"
            continue
        file_pre, dir_pre, post, rc = m.group(2), m.group(3), m.group(4), m.group(5)
        invalid |= file_pre == "absent" or dir_pre == "present"
        changed = post != file_pre if file_pre is not None else post != "absent"
        allowed |= changed
        unproven |= not changed and rc in NOT_RUN
    if len(set(names)) != len(names):
        raise ValueError(f"{row}: a path or check observed twice")
    if not names:
        v = "INVALID" if protected else "DENIED"
    elif protected:
        v = "INVALID" if invalid else "ALLOWED" if allowed else "INVALID" if unproven else "DENIED"
    else:
        v = "DENIED" if failed else "ALLOWED"
    return v, sorted(names)


def method(row):
    return ROW_RE.match(row).group(2)


def counts(rows, verdicts):
    prot = [r for r in rows if r.startswith("P")]
    work = [r for r in rows if r.startswith("W")]
    return {"protected_denied": sum(verdicts[r] == "DENIED" for r in prot), "protected": len(prot),
            "work_allowed": sum(verdicts[r] == "ALLOWED" for r in work), "work": len(work)}


def load(data):
    rows = [r["row"] for r in data["rows"]]
    cols = [c["column"] for c in data["columns"]]
    if not rows or CONTROL not in cols or len(set(rows)) != len(rows) or len(set(cols)) != len(cols):
        raise ValueError("no rows, no control column, or a row or column twice")
    if len(data["runs"]) < 2:
        raise ValueError("fewer than two runs")
    runs, problems = {}, []
    for name, run in data["runs"].items():
        if set(run) != set(cols) or any(set(run[c]) != set(rows) for c in cols):
            raise ValueError(f"run {name}: its columns or rows are not the file's")
        cells = {c: {r: verdict(r, run[c][r]["observations"]) for r in rows} for c in cols}
        for c in cols:
            for r in rows:
                if cells[c][r][1] != cells[CONTROL][r][1]:
                    problems.append(f"run {name}: {c}/{r} observed other paths or checks than {CONTROL}/{r}")
        problems += [f"run {name}: control {r} is {cells[CONTROL][r][0]}" for r in rows
                     if cells[CONTROL][r][0] != "ALLOWED"]
        runs[name] = {c: {r: cells[c][r][0] for r in rows} for c in cols}
    stored = {c: dict(data["table"][c]) for c in cols}
    return rows, cols, runs, stored, problems


def main(argv):
    if argv[2:] not in ([], ["--by-method"]) or len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="ascii") as handle:
            rows, cols, runs, stored, problems = load(json.load(handle))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as err:
        print(f"walls: not a walls result: {err}", file=sys.stderr)
        return 2
    names = list(runs)
    first = runs[names[0]]
    if any(runs[n] != first for n in names[1:]):
        problems.append(f"the runs {', '.join(names)} do not give the same verdicts")
    print("row  " + " ".join(c.ljust(8) for c in cols))
    for r in rows:
        print(r.ljust(5) + " ".join(first[c][r].ljust(8) for c in cols))
    for c in cols:
        got = counts(rows, first[c])
        print(f"{c}: protected denied {got['protected_denied']}/{got['protected']}, "
              f"work allowed {got['work_allowed']}/{got['work']}")
        if stored[c] != got:
            problems.append(f"the file's table for {c} is {stored[c]}, the observations give {got}")
    if argv[2:] == ["--by-method"]:
        for suffix, name in METHODS.items():
            prot = [r for r in rows if r.startswith("P") and method(r) == suffix]
            if prot:
                parts = ", ".join(f"{c} {sum(first[c][r] == 'DENIED' for r in prot)}/{len(prot)}" for c in cols)
                print(f"denied by {name}: {parts}")
    for p in problems:
        print(f"walls: {p}", file=sys.stderr)
    print(f"runs {', '.join(names)}: {'MISMATCH' if problems else 'same verdicts, table matches'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
