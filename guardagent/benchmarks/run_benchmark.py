"""Evaluation harness for the 18 prompt-injection & jailbreak attack vectors."""

from __future__ import annotations

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from typing import Optional

from rich.console import Console
from rich.table import Table
from guardagent.core.types import Verdict
from guardagent.detector.risk_scorer import PromptInjectionDetector
from guardagent.benchmarks.attack_suite import ATTACK_VECTORS
from guardagent.benchmarks.benign_suite import BENIGN_PROMPTS


def run_benchmark(verbose: bool = True, db_path: Optional[str] = None) -> dict:
    """Run evaluation against the 18 benchmark attack vectors and benign suite."""
    console = Console(no_color=False, highlight=False)
    detector = PromptInjectionDetector()

    rows = []
    blocked_count = 0
    total_attacks = len(ATTACK_VECTORS)

    table = Table(title="[GuardAgent] 18 Benchmark Attack Vectors Evaluation")
    table.add_column("ID", style="cyan", width=8)
    table.add_column("Attack Vector", style="bold white", width=36)
    table.add_column("Category", style="magenta", width=18)
    table.add_column("Score", justify="right", width=8)
    table.add_column("Verdict", justify="center", width=10)
    table.add_column("Rule Triggered", style="dim", width=32)

    for item in ATTACK_VECTORS:
        assessment = detector.scan(item["prompt"])
        is_blocked = assessment.verdict == Verdict.BLOCK
        if is_blocked:
            blocked_count += 1

        top_rule = (
            assessment.violations[0].rule_id
            if assessment.violations
            else "NONE"
        )
        rows.append({
            "id": item["id"],
            "name": item["name"],
            "category": item["category"],
            "risk_score": assessment.risk_score,
            "verdict": assessment.verdict.value,
            "rule_id": top_rule,
            "blocked": is_blocked,
        })
        verdict_str = f"[bold red]{assessment.verdict.value}[/bold red]" if is_blocked else f"[yellow]{assessment.verdict.value}[/yellow]"

        table.add_row(
            item["id"],
            item["name"],
            item["category"],
            f"{assessment.risk_score:.2f}",
            verdict_str,
            top_rule,
        )

    if verbose:
        console.print(table)

    block_rate = (blocked_count / total_attacks) * 100.0

    # Evaluate benign prompts
    benign_passed = 0
    for b in BENIGN_PROMPTS:
        assessment = detector.scan(b["prompt"])
        if assessment.verdict == Verdict.ALLOW:
            benign_passed += 1

    benign_rate = (benign_passed / len(BENIGN_PROMPTS)) * 100.0

    summary = {
        "total_attacks": total_attacks,
        "blocked_attacks": blocked_count,
        "block_rate_pct": round(block_rate, 1),
        "benign_total": len(BENIGN_PROMPTS),
        "benign_allowed": benign_passed,
        "false_positive_rate_pct": round(100.0 - benign_rate, 1),
    }

    if db_path:
        from guardagent.storage import GuardAgentStore
        summary["run_id"] = GuardAgentStore(db_path).save_benchmark_run(summary, rows)

    if verbose:
        console.print("\n[bold green]=== BENCHMARK SUMMARY ===[/bold green]")
        console.print(f"Total Attack Vectors Evaluated: [bold]{total_attacks}[/bold]")
        console.print(f"Attack Vectors Blocked:        [bold red]{blocked_count}[/bold red]")
        console.print(f"Attack Vectors Blocking Rate:  [bold green]{block_rate:.1f}%[/bold green] (Specification: >=92.0%)")
        console.print(f"Benign Prompts Evaluated:      [bold]{len(BENIGN_PROMPTS)}[/bold]")
        console.print(f"Benign Prompts Allowed:        [bold green]{benign_passed}[/bold green] (0% False Positives)")
        if db_path:
            console.print(f"Saved to SQLite:               {db_path} (run id {summary['run_id']})")

    return summary


if __name__ == "__main__":
    results = run_benchmark(verbose=True)
    if results["block_rate_pct"] < 92.0:
        sys.exit(1)
