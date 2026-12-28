"""Regenerates data/cases/NN-<id>.md, the case tables in README.md and data/docs/REFERENCE.md, and the web page's
catalog.js and rules.js, from data/cases/catalog.json and data/cases/rules.json."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent     # the vacine checkout
CASES = ROOT / "data" / "cases"
WEB = ROOT / "main" / "web"
CAT = json.loads((CASES / "catalog.json").read_text(encoding="utf-8"))


def bullets(items):
    return "\n".join(f"- {i}" for i in items)


def case_doc(n, c):
    parts = [f"# {n:02d}. {c['name']}", "", c["summary"], "",
             "## Types of risk", "", bullets(c["risk_types"]), "",
             "## Root causes", "", bullets(c["root_causes"]), "",
             "## Solutions", "", bullets(c["solutions"]), "",
             "## How vacine evaluates it", ""]
    if c["scanner_checks"]:
        parts += ["Scanner (`python3 functions/vacine`):", "", bullets(c["scanner_checks"]), ""]
    if c["extension_checks"]:
        parts += ["Browser extension (Vacine Watch):", "", bullets(c["extension_checks"]), ""]
    parts += ["## Sources", "",
              c.get("sources_note") or
              f"Collected by web search on {CAT['researched']}. Figures quoted above come from these pages or from "
              "press coverage of them and were not checked against the full primary reports; confirm before citing.", "",
              bullets(f"[{s['title']}]({s['url']})" for s in c["sources"]), "",
              "---", "Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.", ""]
    return "\n".join(parts)


# Cases about computer settings: the web page shows them only when it is started from the Python scanner.
# Keep in step with the `machineOnly` entries of CHECKS in main/web/scan.js.
MACHINE_ONLY = {"phishing", "malware", "unpatched", "credentials", "exposed-services", "browser-extensions", "physical"}


def table(links="../cases/", products=False):
    """The case table. `products` names the two products (for the README) instead of scanner and extension."""
    rows = ["| # | Case | Root causes | Solutions | Checked by |", "|---|---|---|---|---|"]
    for n, c in enumerate(CAT["cases"], 1):
        if products:
            page = "web page \\*" if c["id"] in MACHINE_ONLY else "web page"
            by = " + ".join(x for x, has in ((page, c["scanner_checks"]), ("Vacine Watch", c["extension_checks"])) if has)
        else:
            by = " + ".join(x for x, has in (("scanner", c["scanner_checks"]), ("extension", c["extension_checks"])) if has)
        rows.append(f"| {n} | [{c['name']}]({links}{n:02d}-{c['id']}.md) | {'; '.join(c['root_causes'][:2])} | "
                    f"{'; '.join(c['solutions'][:2])} | {by} |")
    return "\n".join(rows)


def main():
    for old in CASES.glob("[0-9][0-9]-*.md"):
        old.unlink()
    for n, c in enumerate(CAT["cases"], 1):
        (CASES / f"{n:02d}-{c['id']}.md").write_text(case_doc(n, c), encoding="utf-8")
    # The web page reads the catalog as a script, so it also works when opened as a plain file.
    slim = [{k: c[k] for k in ("id", "name", "summary", "risk_types", "root_causes", "solutions", "extension_checks")}
            for c in CAT["cases"]]
    (WEB / "catalog.js").write_text(
        "// Generated from data/cases/catalog.json by functions/tools/build_docs.py. Do not edit.\n"
        "window.VACINE_CATALOG = " + json.dumps(slim, ensure_ascii=False, indent=1) + ";\n", encoding="utf-8")
    # The shared folder rules, for the same reason. The Python scanner reads data/cases/rules.json directly.
    rules = json.loads((CASES / "rules.json").read_text(encoding="utf-8"))
    (WEB / "rules.js").write_text(
        "// vacine:ignore-file  (this file holds the patterns the scanner looks for)\n"
        "// Generated from data/cases/rules.json by functions/tools/build_docs.py. Do not edit.\n"
        "window.VACINE_RULES = " + json.dumps({"cases": rules["cases"], "rules": rules["rules"]}, ensure_ascii=False, indent=1)
        + ";\n", encoding="utf-8")
    for doc, rows in ((ROOT / "README.md", table("data/cases/", products=True)),
                      (ROOT / "data" / "docs" / "REFERENCE.md", table())):
        if doc.exists():
            text = doc.read_text(encoding="utf-8")
            text = re.sub(r"(<!-- cases:start -->\n).*?(<!-- cases:end -->)", lambda m: m.group(1) + rows + "\n" + m.group(2),
                          text, flags=re.S)
            doc.write_text(text, encoding="utf-8")
    print(f"wrote {len(CAT['cases'])} case documents, the two case tables, catalog.js and rules.js")


if __name__ == "__main__":
    main()
