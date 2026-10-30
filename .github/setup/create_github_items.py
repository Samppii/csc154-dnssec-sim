"""Create labels, sprint milestones and issues with the gh CLI (REST only).

Usage:  python3 .github/setup/create_github_items.py OWNER/REPO
Idempotent: existing labels/milestones are reused, and issues with an identical title are skipped.
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from issues import ISSUES, LABELS, MILESTONES  # noqa: E402


def gh(*args, data=None):
    cmd = ["gh", "api", *args]
    if data is not None:
        cmd += ["--input", "-"]
    r = subprocess.run(cmd, input=json.dumps(data) if data is not None else None,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: {r.stderr or r.stdout}")
    return json.loads(r.stdout) if r.stdout.strip() else None


def main(repo):
    base = f"repos/{repo}"

    existing = {l["name"] for l in gh(f"{base}/labels?per_page=100")}
    for name, color, desc in LABELS:
        if name not in existing:
            gh("-X", "POST", f"{base}/labels", data={"name": name, "color": color, "description": desc})
    print(f"labels ok ({len(LABELS)})")

    ms = {m["title"]: m["number"] for m in gh(f"{base}/milestones?state=all&per_page=100")}
    for title, due, desc in MILESTONES:
        if title not in ms:
            ms[title] = gh("-X", "POST", f"{base}/milestones",
                           data={"title": title, "due_on": due, "description": desc})["number"]
    print(f"milestones ok ({len(MILESTONES)})")

    have = {i["title"] for i in gh(f"{base}/issues?state=all&per_page=100") if "pull_request" not in i}
    made = 0
    for it in ISSUES:
        if it["t"] in have:
            continue
        n = gh("-X", "POST", f"{base}/issues",
               data={"title": it["t"], "body": it["b"], "labels": it["l"], "milestone": ms[it["m"]]})["number"]
        print(f"  #{n} {it['t']}")
        made += 1
    print(f"issues created: {made} (total defined {len(ISSUES)})")


if __name__ == "__main__":
    main(sys.argv[1])
