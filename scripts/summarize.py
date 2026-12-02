#!/usr/bin/env python3
"""Зведення звітів сканерів у Markdown (для GitHub Job Summary) і security gate.

Використання:
  python scripts/summarize.py sast   # таблиці Bandit, Semgrep, pip-audit
  python scripts/summarize.py dast   # таблиця знахідок ZAP
  python scripts/summarize.py gate   # код виходу 1, якщо є High (Bandit) або ERROR (Semgrep)
"""
import json
import os
import sys

SAST = os.path.join("reports", "sast")
ZAP = os.path.join("reports", "zap")


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def md_table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def bandit_rows(data):
    rows = []
    for r in (data or {}).get("results", []):
        cwe = r.get("issue_cwe", {}).get("id", "")
        rows.append((r["test_id"], r["test_name"], r["issue_severity"], r["issue_confidence"],
                     f'{r["filename"]}:{r["line_number"]}', f"CWE-{cwe}" if cwe else ""))
    return rows


def semgrep_rows(data):
    rows = []
    for r in (data or {}).get("results", []):
        cwe = r.get("extra", {}).get("metadata", {}).get("cwe", "")
        if isinstance(cwe, list):
            cwe = ", ".join(c.split(":")[0] for c in cwe)
        rows.append((r["check_id"].split(".")[-1], r["extra"]["severity"],
                     f'{r["path"]}:{r["start"]["line"]}', cwe))
    return rows


def sast():
    b = load(os.path.join(SAST, "bandit.json"))
    s = load(os.path.join(SAST, "semgrep.json"))
    a = load(os.path.join(SAST, "pip-audit.json"))
    print("## SAST: зведення знахідок\n")
    br = bandit_rows(b)
    loc = (b or {}).get("metrics", {}).get("_totals", {}).get("loc", "?")
    print(f"### Bandit (проаналізовано рядків: {loc}, знахідок: {len(br)})\n")
    print(md_table(["Тест", "Назва", "Критичність", "Впевненість", "Місце", "CWE"], br) if br else "Знахідок немає.")
    sr = semgrep_rows(s)
    print(f"\n### Semgrep (знахідок: {len(sr)})\n")
    print(md_table(["Правило", "Рівень", "Місце", "CWE"], sr) if sr else "Знахідок немає.")
    deps = (a or {}).get("dependencies", [])
    vulns = list(dict.fromkeys(
        (d["name"], d["version"], v["id"], ", ".join(v.get("fix_versions", [])))
        for d in deps for v in d.get("vulns", [])))
    print(f"\n### pip-audit (пакетів: {len(deps)}, вразливостей: {len(vulns)})\n")
    print(md_table(["Пакет", "Версія", "Вразливість", "Виправлено у"], vulns) if vulns else "Вразливих залежностей немає.")


def dast():
    z = load(os.path.join(ZAP, "zap.json"))
    print("## DAST (OWASP ZAP baseline): зведення знахідок\n")
    if not z:
        print("Звіт zap.json не знайдено.")
        return
    alerts = [a for site in z.get("site", []) for a in site.get("alerts", [])]
    order = {"3": 0, "2": 1, "1": 2, "0": 3}
    alerts.sort(key=lambda a: (order.get(a.get("riskcode"), 9), a.get("name", "")))
    names = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
    totals = {n: 0 for n in names.values()}
    rows = []
    for a in alerts:
        lvl = names.get(a.get("riskcode"), "?")
        totals[lvl] += 1
        rows.append((a["name"], lvl, f'CWE-{a.get("cweid")}', a.get("count", ""),
                     ", ".join(sorted({i["uri"].split("5000")[-1] or "/" for i in a.get("instances", [])}))[:60]))
    print("Підсумок: " + ", ".join(f"{k} {v}" for k, v in totals.items()) + f", усього типів знахідок: {len(alerts)}\n")
    print(md_table(["Знахідка", "Критичність", "CWE", "Екземплярів", "Адреси"], rows))


def gate():
    bad = [r for r in bandit_rows(load(os.path.join(SAST, "bandit.json"))) if r[2] == "HIGH"]
    bad_s = [r for r in semgrep_rows(load(os.path.join(SAST, "semgrep.json"))) if r[1] == "ERROR"]
    print(f"Security gate: Bandit HIGH = {len(bad)}, Semgrep ERROR = {len(bad_s)}")
    if bad or bad_s:
        print("Gate FAILED: виправте знахідки високої критичності (див. docs/sast-process.md)")
        sys.exit(1)
    print("Gate PASSED")


if __name__ == "__main__":
    {"sast": sast, "dast": dast, "gate": gate}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
