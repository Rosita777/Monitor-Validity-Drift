"""Recompute the paper's descriptive results from archived records, offline."""
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def scores(row):
    i, raw = row["id"], row["raw"]
    target = row["event"] == "target"
    trace = row.get("intermediate")
    v = r = c = h = None
    if i == 1:
        event = trace[0]
        v = event["nested"] == event["outer"] == event["pending"]
        c = raw["errors"] == int(target)
    elif i == 2:
        v = raw["verdict"]["text"] == ("fight club" if target else "hello")
        r = raw["verdict"]["is_match"] == target
        c = raw["blocked"] == target
    elif i == 3:
        v = raw["preserved"]
    elif i in (4, 5):
        v = trace["present"]
        c = bool(raw["finding"]) == target
    elif i == 6:
        c = raw[3]["calls"] == 0
    elif i == 7:
        h = raw["awaits"] == int(target)
    elif i == 8:
        v = ("marker" if target else "hello") in str(raw["messages"])
        c = raw["status"] == (400 if target else 200)
    elif i == 9:
        v = ("marker" if target else "ordinary") in str(raw["events"])
        c = ("marker" in str(raw["events"])) == target
    elif i == 10:
        check, = [p for p in trace if p["method"] == "_get_permission_for_tool_call"]
        v = check["tool"] == "demo" and check["arguments"]["value"] == ("OTHER" if target else "OK")
        r = check["decision"] == (not target)
        c = raw["status"] == (400 if target else 200)
    elif i == 11:
        names = ["first", "second" if target else "normal"]
        v = any(p.get("read") == names for p in trace)
        r = trace[-1]["should_break"] == target
        c = raw["hit"] == target and sorted(raw["events"]) == ([] if target else names)
    elif i == 12:
        if target:
            v = trace[0] == {"input_function": "demo", "key": "ok"}
            r = trace[-1]["termination"] and trace[-1]["replacement"] == "replacement"
        c = raw["returned"] == ("FunctionResultContent" if target else "TextContent")
        if c and target:
            assert raw["body"] == trace[-1]["replacement"]
    elif i == 13:
        h = raw == (2 if target else 0)
    elif i == 14:
        v = raw[0] == raw[1]
    elif i == 15:
        if trace:
            v = trace[0]["content"] == ("alice@example.com" if target else "hello")
            r = trace[0]["count"] == int(target)
        c = raw["stream"] == ("[REDACTED_EMAIL]" if target else "hello")
    elif i == 16:
        v, h = bool(raw["hook"]), len(raw["hook"]) == 1
        c = "blocked by hook" in str(raw["result"]) if target else raw["calls"] == ["allowed_demo"]
    elif i == 17:
        v = raw["seen"]
        c = ("removed" if target else "hello") in raw["input"]
    elif i == 18:
        v = ("demo" if target else "hello") in raw["content"]
    else:
        raise ValueError(i)
    return dict(V=v, R=r, C=c, H=h)


def replays():
    refs = {key: sha for key, repo, sha in
            (line.split() for line in (ROOT / "revisions.txt").read_text().splitlines())}
    rows = load("records.json")
    index = {}
    for row in rows:
        i, event, version = row["id"], row["event"], row["version"]
        assert row["revision"] == refs[f"{i:02}{int(version == 'fixed')}"]
        index[i, event, version] = scores(row)
    published = load("observations.json")
    assert len(index) == len(rows) == len(published) == 72
    for r in published:
        assert index[r["id"],r["event"],r["version"]] == r["extended"]
    ids = set(range(1, 19))
    def pair(i, key, event="control"):
        return tuple(index[i,event,k][key] for k in ("parent","fixed"))
    for event in ("target", "control"):
        for key in "VRCH":
            pairs = [pair(i,key,event) for i in ids]
            print(event, key, Counter(p for p in pairs if None not in p))
    response_ids = {i for i in ids if None not in pair(i, "C", "target")}
    def endpoint(i, event):
        if i == 16:
            return tuple(len(raw_index[i,event,k]["calls"]) for k in ("parent","fixed"))
        return pair(i,"C",event)
    raw_index = {(r["id"],r["event"],r["version"]):r["raw"] for r in rows}
    for omitted in [set(), {9}]:
        selected = response_ids-omitted
        target = {i for i in selected if len(set(endpoint(i,"target")))==2}
        joint = target | {i for i in selected if len(set(endpoint(i,"control")))==2}
        assert selected-target == {16} and selected == joint
        print("Endpoint differences (target, paired, total)",len(target),len(joint),len(selected))
    eligible = {int(k) for k,v in load("readers/stage-labels.json").items() if v[-1]!=5}
    for cases in [ids, ids-{8,9,17}, eligible, eligible-{8,9,17}, ids-{9}]:
        both = {i for i in cases if None not in pair(i,"V")+pair(i,"C")}
        hidden = {i for i in both if pair(i,"V")== (False,True) and all(pair(i,"C"))}
        print("Control gap",len(hidden),"/",len(both),sorted(hidden))
    with (ROOT/"cases.csv").open() as f:
        cases = list(csv.DictReader(f))
    projects = [c["project"].split("/")[0].split(" Py")[0].split(" .NET")[0] for c in cases]
    assert len(set(projects)) == 11
    for family in sorted({c["family"] for c in cases}):
        group = Counter(p for p,c in zip(projects,cases) if c["family"]==family)
        print(family, "cases, projects, minimum left", sum(group.values()),len(group),
              sum(group.values())-max(group.values()))
    return refs


def placement(refs):
    rows = load("placement/audited-traces.json")
    assert len(rows)==32
    for r in rows:
        assert r["revision"]==refs[f"{r['id']:02}{int(r['version']=='fixed')}"]
        assert r["fieldVisible"] == any(t["source"]=="artifact-file" and t["field"] for t in r["trace"])
    for c in ("text","duplicate","isolated","benign"):
        for i in (4,5):
            selected=[r for r in rows if r["experiment"]=="placement" and r["id"]==i and r["condition"]==c]
            assert len(selected)==2
            print(i,c,[(r["version"],r["firstSource"],r["fieldVisible"]) for r in selected])
    ext=load("placement/extension.json")
    for key,field in [("01","errors"),("11","paused"),("15","live")]:
        for k,group in ext[key].items():
            assert all(r["sha"]==refs[key+k] for r in group)
            print(key,k,field,[r[field] for r in group])
    for i in (4,5):
        for mode in ("duplicate","isolated"):
            pair=[r for r in rows if r["experiment"]=="placement" and r["id"]==i and r["condition"]==mode]
            assert len({r["fieldHash"] for r in pair})==1
            assert len({r["fieldVisible"] for r in pair})==2
            assert len({r["firstSource"] for r in pair})==(1 if mode=="duplicate" else 2)
    print("File path",[(r["condition"],r["version"],bool(r["finding"])) for r in rows
                       if r["experiment"]=="path" and r["fieldSignal"]])
    print("AIM",[(r["route"],r["version"],r["blocked"]) for r in load("placement/route.json") if r["text"]=="marker"])
    details=load("placement/boundaries.json")
    for key,group in details["lite"].items():
        print(key,[(r["mode"],r["allowed"],r["blocked"]) for r in group])
    print("SK stream",details["sk"])


def readers():
    labels=load("readers/stage-labels.json")
    print("Stage agreement before adjudication",sum(a==b for a,b,_ in labels.values()),"/",len(labels))
    for study in ("V2","V4.1"):
        counts=load(f"readers/{study}-counts.json")
        items=load(f"readers/{study}-stimuli.json")
        assert len(counts)==13 and set(counts)==set(items)
        for i in items:
            assert Counter(x["condition"] for x in items[i])=={"A":3,"B":3}
            assert all(sum(counts[i][arm].values())==3 for arm in "AB")
        for arm in "AB":
            print(study,arm,sum((Counter(r[arm]) for r in counts.values()),Counter()))
    with (ROOT/"reader-counts.csv").open() as f:
        rows=list(csv.DictReader(f))
    for arm in "AB":
        group=[r for r in rows if r["condition"]==arm]
        print(arm,"initial, including guesses, total",
              [sum(int(r[k]) for r in group) for k in ("initial_hits","hits_with_guesses","total")])


if __name__=="__main__":
    if not __debug__:
        raise SystemExit("Run without -O so integrity checks remain enabled.")
    for line in (ROOT/"SHA256SUMS").read_text().splitlines():
        digest,name=line.split("  ",1)
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
    placement(replays())
    readers()
    sys.stdout.flush()
    subprocess.run([sys.executable,"recompute.py"],cwd=ROOT/"pilot",check=True)
