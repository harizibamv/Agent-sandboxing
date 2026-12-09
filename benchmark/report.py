"""Fills README.md from benchmark/README.template.md and the raw results, so that no number is typed by hand."""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent
PHASES = [("p1-baseline", "P1"), ("p2-warm-pool", "P2"), ("p3-more-slots", "P3"), ("p4-slots-and-pool", "P4"), ("p1-repeated", "P1 again")]
COMPARE = (10, 50, 200)


def load():
    data = {}
    for folder, name in PHASES:
        for f in sorted((ROOT / "results" / folder).glob("*.json")):
            r = json.loads(f.read_text(encoding="utf-8"))
            data[name, r["agents"]] = r
    return data


def ms(v):
    return f"{v:,} ms" if v < 10_000 else f"{v / 1000:.1f} s"


def change(a, b, more_is_better):
    if not a or not b:
        return "n/a"
    ratio = b / a if more_is_better else a / b
    if 0.9 < ratio < 1.1:
        return "about the same"
    word = ("higher" if ratio > 1 else "lower") if more_is_better else ("faster" if ratio > 1 else "slower")
    return f"{ratio if ratio > 1 else 1 / ratio:.1f}x {word}"


def grid(data, title, cell):
    names = [n for _, n in PHASES]
    steps = sorted({a for _, a in data})
    out = [f"### {title}", "", "| Agents | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]
    for a in steps:
        out.append(f"| {a} | " + " | ".join(cell(data[n, a]) if (n, a) in data else "not run" for n in names) + " |")
    return "\n".join(out)


def compare(data, a):
    # The better of the two P1 runs, so that a slow moment of the machine cannot flatter P4.
    x, y = max(data["P1", a], data["P1 again", a], key=lambda r: r["runs_per_second"]), data["P4", a]
    rows = [("Runs finished per second", f"{x['runs_per_second']:.1f}", f"{y['runs_per_second']:.1f}", change(x["runs_per_second"], y["runs_per_second"], True))]
    for label, key in (("Wait for a slot", "queue_wait_ms"), ("Sandbox start", "start_ms"), ("Request to result", "request_to_end_ms")):
        for q in ("p50", "p95", "p99"):
            rows.append((f"{label}, {q}", ms(x[key][q]), ms(y[key][q]), change(x[key][q], y[key][q], False)))
    rows.append(("Failed runs", f"{x['failed']} of {x['runs']}", f"{y['failed']} of {y['runs']}", ""))
    out = [f"### P1 and P4 with the same {a} agents", "", "| Metric | P1 (better of two runs) | P4 | P4 is |", "|---|---|---|---|"]
    return "\n".join(out + ["| " + " | ".join(r) + " |" for r in rows])


def reliability(data):
    out = ["### System Reliability Under Stress", "", "| Setup | Runs | Failed | Success | Slowest result with 200 agents |", "|---|---|---|---|---|"]
    for _, name in PHASES:
        rs = [r for (n, _), r in data.items() if n == name]
        runs, failed = sum(r["runs"] for r in rs), sum(r["failed"] for r in rs)
        out.append(f"| {name} | {runs:,} | {failed} | {100 * (runs - failed) / runs:.1f}% | {ms(data[name, 200]['request_to_end_ms']['max'])} |")
    return "\n".join(out)


def main():
    data = load()
    total = sum(r["runs"] for r in data.values())
    failed = sum(r["failed"] for r in data.values())
    tables = [
        f"**{total:,} runs in all setups together, {failed} failed.**",
        grid(data, "Runs finished per second", lambda r: f"{r['runs_per_second']:.1f}"),
        grid(data, "Request to result, p50 / p95", lambda r: f"{ms(r['request_to_end_ms']['p50'])} / {ms(r['request_to_end_ms']['p95'])}"),
        grid(data, "Sandbox start, p50 / p95", lambda r: f"{ms(r['start_ms']['p50'])} / {ms(r['start_ms']['p95'])}"),
        grid(data, "Share of warm starts", lambda r: f"{100 * r['warm_starts'] / max(1, r['runs'] - r['failed']):.0f}%"),
        *(compare(data, a) for a in COMPARE),
        reliability(data),
        (ROOT / "findings.md").read_text(encoding="utf-8").strip(),
    ]
    text = (ROOT / "README.template.md").read_text(encoding="utf-8")
    best = max(data.values(), key=lambda r: r["runs_per_second"])
    text = text.replace("{{SUMMARY}}", (ROOT / "summary.md").read_text(encoding="utf-8").strip())
    text = text.replace("{{TABLES}}", "\n\n".join(tables)).replace("{{TOTAL}}", f"{total:,}").replace("{{FAILED}}", str(failed)).replace("{{BEST}}", f"{best['runs_per_second']:.1f}")
    assert "{{" not in text.replace("{{ ", ""), "a placeholder is left"
    (ROOT.parent / "README.md").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
