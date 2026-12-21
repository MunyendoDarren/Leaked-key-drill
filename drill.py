#!/usr/bin/env python3
"""Leaked API key drill. Everything is local and fake. Run: python drill.py help"""
import json, os, re, secrets, subprocess, sys, time
from pathlib import Path

LAB = Path(os.getenv("DRILL_DIR", "lab_state"))
STATE, REPO = LAB / "state.json", LAB / "public_repo"
KEY_RE = re.compile(r"LABKEY_[0-9a-f]{32}")
HELP = """start          begin the drill (an alert appears)
logs           show API access log
scan           search files AND git history for keys
revoke KEY     disable a key
rotate         issue a new key and give it to the app
scrub          remove the key from the current file
verify         check whether you have recovered
note "text"    record a decision or observation
report         write INCIDENT_REPORT.md"""

def now():
    return time.time()

def stamp(t):
    return time.strftime("%H:%M:%S", time.gmtime(t))

def load():
    if not STATE.exists():
        sys.exit("No drill running. Use: python drill.py start")
    return json.loads(STATE.read_text())

def save(s):
    STATE.write_text(json.dumps(s, indent=2))

def git(*args):
    cmd = ["git", "-C", str(REPO), "-c", "user.name=Drill", "-c", "user.email=drill@example.test", *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

def new_key(s):
    key = "LABKEY_" + secrets.token_hex(16)  # made at run time, never stored in your repo
    s["keys"][key] = "active"
    return key

def use(s, key, who):
    ok = s["keys"].get(key) == "active"
    s["log"].append({"t": now(), "who": who, "key": "..." + key[-4:], "status": 200 if ok else 401})
    return ok

def start():
    if STATE.exists():
        sys.exit("A drill already exists. Delete lab_state/ to restart.")
    REPO.mkdir(parents=True)
    s = {"keys": {}, "log": [], "events": []}
    key = new_key(s)
    s.update(leaked=key, app=key)
    git("init", "-q")
    (REPO / "config.py").write_text(f'API_KEY = "{key}"\n')
    git("add", "config.py")
    git("commit", "-qm", "Add config")
    use(s, key, "app 10.0.0.5")
    use(s, key, "unknown 203.0.113.66")
    s["events"].append([now(), "ALERT: unfamiliar IP used the production API key"])
    save(s)
    print("ALERT: unfamiliar IP used the production API key. The clock is running.\n" + HELP)

def scan_text():
    history = git("log", "-p", "--all")
    current = "".join(p.read_text() for p in REPO.glob("*.py"))
    return set(KEY_RE.findall(current)), set(KEY_RE.findall(history))

def report(s):
    revoked = next((t for t, e in s["events"] if e == "Revoked leaked key"), None)
    bad = [r for r in s["log"] if r["who"].startswith("unknown") and r["status"] == 200]
    minutes = f"{(revoked - s['events'][0][0]) / 60:.1f} minutes" if revoked else "NOT CONTAINED"
    lines = ["# Incident report: leaked API key (drill)", "",
             f"- Time to containment: {minutes}",
             f"- Successful attacker requests: {len(bad)}", "",
             "## Timeline (UTC)", "| Time | Event |", "|---|---|"]
    lines += [f"| {stamp(t)} | {e} |" for t, e in s["events"]]
    for heading in ("Summary", "Root cause", "Impact", "What went well", "What went badly", "Actions (owner, due date)"):
        lines += ["", f"## {heading}", "_Write this yourself._"]
    Path("INCIDENT_REPORT.md").write_text("\n".join(lines) + "\n")

def main(argv):
    cmd, arg = (argv + ["help", ""])[0], (argv[1] if len(argv) > 1 else "")
    if cmd == "start":
        return start()
    if cmd not in ("logs", "scan", "revoke", "rotate", "scrub", "verify", "note", "report"):
        return print(HELP)
    s = load()
    event = None
    # The attacker keeps using the leaked key while you work.
    if s["keys"][s["leaked"]] == "active" and cmd != "revoke":
        use(s, s["leaked"], "unknown 203.0.113.66")
    if cmd == "logs":
        for r in s["log"]:
            print(stamp(r["t"]), r["who"], r["key"], r["status"])
        event = "Reviewed access log"
    elif cmd == "scan":
        current, history = scan_text()
        print("In current files:", current or "none", "\nIn git history:", history or "none")
        event = "Scanned files and history"
    elif cmd == "revoke":
        if arg not in s["keys"]:
            sys.exit("Unknown key. Find it with: python drill.py scan")
        s["keys"][arg] = "revoked"
        event = "Revoked leaked key" if arg == s["leaked"] else "Revoked another key"
    elif cmd == "rotate":
        s["app"] = new_key(s)
        event = "Issued new key to the app"
    elif cmd == "scrub":
        (REPO / "config.py").write_text('import os\nAPI_KEY = os.environ["API_KEY"]\n')
        git("commit", "-qam", "Read key from environment")
        event = "Removed key from current file (history unchanged)"
    elif cmd == "verify":
        checks = {"Leaked key rejected": s["keys"][s["leaked"]] == "revoked",
                  "App works": use(s, s["app"], "app 10.0.0.5"),
                  "No key in current files": not scan_text()[0]}
        for name, ok in checks.items():
            print("PASS" if ok else "FAIL", name)
        event = "Verification " + ("passed" if all(checks.values()) else "failed")
    elif cmd == "note":
        if KEY_RE.search(arg):
            sys.exit("Do not put keys in notes.")
        event = "Note: " + arg
    if event:
        s["events"].append([now(), event])
    save(s)
    if cmd == "report":
        report(s)
        print("Wrote INCIDENT_REPORT.md")

if __name__ == "__main__":
    main(sys.argv[1:])
