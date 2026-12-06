#!/usr/bin/env python3
"""Print every FlowDroid leak (<Result>) with its sink and all its sources.

Each <Result> in the XML = one sink (where data leaves) + the sources whose
data reaches it. This script prints a summary, then one section per Result.

Usage:
    python3 show_leaks.py results_sample01.xml
    python3 show_leaks.py results_sample01.xml --details      # + statement and tainted value
    python3 show_leaks.py results_sample01.xml --paths        # + propagation steps (if the XML has them)
    python3 show_leaks.py results_sample0*.xml --out leaks.txt

These are potential leaks reported by FlowDroid, not confirmed ones.
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ET


def api(el):
    """Recognised API, e.g. 'TelephonyManager.getDeviceId()'."""
    sig = el.get("MethodSourceSinkDefinition")
    if not sig:  # older FlowDroid (2.10) has no definition attribute
        m = re.search(r"<[\w.$]+: \S+ (?:<init>|[\w$]+)\([^)]*\)>", el.get("Statement", ""))
        sig = m.group(0) if m else ""
    if el.get("Category") == "Password Input":
        return "password field (from the layout)"
    m = re.match(r"<([\w.$]+): \S+ (<init>|[\w$]+)\(([^)]*)\)>", sig)
    if not m:
        return sig or el.get("Statement", "?")
    cls = m.group(1).split(".")[-1]
    args = ", ".join(a.split(".")[-1] for a in m.group(3).split(",") if a)
    return f"{cls}.{m.group(2)}({args})"


def where(el):
    """Enclosing app method + line, e.g. 'LoginActivity.onCreate (line 63)'."""
    m = re.match(r"<([\w.$]+): \S+ (<init>|[\w$<>]+)\(", el.get("Method", ""))
    loc = f"{m.group(1)}.{m.group(2)}" if m else el.get("Method", "?")
    line = el.get("LineNumber", "-1")
    return loc + (f"  (line {line})" if line not in ("-1", None) else "  (no line number)")


def tainted(el):
    """Tainted value, e.g. '$r5 (String)' or '$r5.content'."""
    ap = el.find("AccessPath")
    if ap is None:
        return ""
    text = f"{ap.get('Value')} ({ap.get('Type', '').split('.')[-1]})"
    fields = [f.get("Value", "") for f in ap.findall("./Fields/Field")]
    if fields:
        text += " -> field " + ", ".join(re.sub(r"^<[\w.$]+: \S+ ", "", f).rstrip(">") for f in fields)
    return text


def describe(el, indent, details):
    out = [f"{indent}API:      {api(el)}", f"{indent}Location: {where(el)}"]
    if details:
        out.append(f"{indent}Statement: {el.get('Statement', '')}")
        t = tainted(el)
        if t:
            out.append(f"{indent}Tainted:  {t}")
    return out


def report(path, details, paths):
    root = ET.parse(path).getroot()
    results = root.findall(".//Result")
    key = lambda e: (e.get("Statement"), e.get("Method"), e.get("LineNumber"))
    sinks = {key(r.find("Sink")) for r in results}
    sources = {key(s) for r in results for s in r.findall(".//Source")}
    pairs = {(key(r.find("Sink")), key(s)) for r in results for s in r.findall(".//Source")}

    out = [f"#### {path}  [{root.get('TerminationState')}]", ""]
    out += [f"Reported leaks (<Result> elements): {len(results)}",
            f"Distinct sinks:                     {len(sinks)}",
            f"Distinct sources:                   {len(sources)}",
            f"Source-sink associations:           {len(pairs)}"]
    if len(sinks) < len(results):
        out.append(f"(note: {len(results) - len(sinks)} Result(s) repeat a sink already listed, "
                   f"matched by a second sink definition)")
    out.append("")

    for i, r in enumerate(results, 1):
        sink = r.find("Sink")
        srcs = r.findall(".//Source")
        out.append(f"========== LEAK {i} ==========")
        out.append("Sink:")
        out += describe(sink, "  ", details)
        out.append(f"Associated sources ({len(srcs)}):")
        for j, s in enumerate(srcs, 1):
            first, *rest = describe(s, "     ", details)
            out.append(f"  {j:>2}. {first.strip()}")
            out += rest
            if paths:
                steps = s.findall("./TaintPath/PathElement")
                if steps:
                    out.append("     Path:")
                    for st in steps:
                        out.append(f"       -> {where(st).split('  (')[0]}: {st.get('Statement', '')}")
        out.append("")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("xml", nargs="+", help="FlowDroid result XML file(s)")
    ap.add_argument("--details", action="store_true", help="also print the Jimple statement and the tainted value")
    ap.add_argument("--paths", action="store_true", help="also print the propagation steps (TaintPath)")
    ap.add_argument("--out", help="write the output to this file instead of the screen")
    a = ap.parse_args()

    lines = []
    for path in a.xml:
        try:
            lines += report(path, a.details, a.paths)
        except ET.ParseError as e:
            lines += [f"#### {path}", f"Could not read the file ({e}): it is probably incomplete.", ""]
    text = "\n".join(lines) + "\n"
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
        print(f"written {a.out}")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
