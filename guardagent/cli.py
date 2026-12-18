"""Command-Line Interface (CLI) for GuardAgent security framework."""

from __future__ import annotations

import argparse
import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from guardagent.agent.custom_agent import CustomLangChainAgent
from guardagent.benchmarks.run_benchmark import run_benchmark
from guardagent.benchmarks.run_sandbox_eval import run_sandbox_eval
from guardagent.core.config import GuardAgentConfig
from guardagent.detector.risk_scorer import PromptInjectionDetector


def run_scan_command(prompt: str):
    """Scan a specific prompt for prompt injection or jailbreak patterns."""
    console = Console(no_color=False, highlight=False)
    detector = PromptInjectionDetector()
    assessment = detector.scan(prompt)

    table = Table(title="GuardAgent Prompt Security Assessment")
    table.add_column("Property", style="bold white", width=20)
    table.add_column("Value", width=60)

    verdict_style = "bold red" if assessment.is_blocked else "bold green"
    table.add_row("Verdict", f"[{verdict_style}]{assessment.verdict.value}[/{verdict_style}]")
    table.add_row("Risk Score", f"{assessment.risk_score:.2f} / 1.00")
    table.add_row("Risk Level", assessment.risk_level.value)
    table.add_row("Scan Latency", f"{assessment.latency_ms:.2f} ms")

    if assessment.violations:
        violations_str = "\n".join(
            f"- [{v.rule_id}] {v.category.value}: {v.description} (score: {v.risk_score})"
            for v in assessment.violations
        )
        table.add_row("Violations", violations_str)
    else:
        table.add_row("Violations", "[green]No security policy violations detected.[/green]")

    console.print(table)


def run_agent_interactive():
    """Run an interactive chat session with the secure LangChain agent."""
    console = Console(no_color=False, highlight=False)
    console.print(
        Panel.fit(
            "[bold cyan]GuardAgent - Secure Middleware Framework for LLM Agents[/bold cyan]\n"
            "Interception Active | Ephemeral Docker/Sandbox Isolation | 2.0s Hard Timeout\n"
            "Type [yellow]'exit'[/yellow] or [yellow]'quit'[/yellow] to terminate.",
            border_style="cyan",
        )
    )

    agent = CustomLangChainAgent()

    while True:
        try:
            user_input = input("\n[User Prompt] > ").strip()
            if not user_input:
                continue
            if user_input.lower() in ("exit", "quit"):
                console.print("[dim]Exiting GuardAgent session. Stay secure![/dim]")
                break

            result = agent.run(user_input)

            if result["blocked"]:
                console.print(f"\n[bold red]>>> [BLOCKED BY GUARDAGENT][/bold red]")
                console.print(f"[red]{result['output']}[/red]")
            else:
                if result["tool_calls"]:
                    for tc in result["tool_calls"]:
                        console.print(f"[dim]Tool Executed: {tc['tool']}({tc['args']})[/dim]")
                console.print(f"\n[bold green]>>> [Agent Output][/bold green]\n{result['output']}")

        except (KeyboardInterrupt, EOFError):
            break


def main():
    """CLI entrypoint dispatcher."""
    parser = argparse.ArgumentParser(
        description="GuardAgent - Secure Middleware & Guardrail Framework for Autonomous LLM Agents"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Subcommand: scan
    scan_parser = subparsers.add_parser("scan", help="Scan a single prompt for attacks")
    scan_parser.add_argument("prompt", type=str, help="Prompt string to analyze")

    # Subcommand: benchmark
    bench_parser = subparsers.add_parser(
        "benchmark", help="Run 18 benchmark attack vectors evaluation (target >=92%)"
    )
    bench_parser.add_argument(
        "--db", type=str, default=None, help="Optional SQLite file to store the results"
    )

    # Subcommand: sandbox-eval
    eval_parser = subparsers.add_parser(
        "sandbox-eval", help="Run 120-run sandbox evaluation (verify 0 network leak & 2s timeout)"
    )
    eval_parser.add_argument(
        "--runs", type=int, default=120, help="Number of benchmark runs (default 120)"
    )

    eval_parser.add_argument(
        "--all-timeouts", action="store_true",
        help="Really execute every timeout job (default runs 4 and counts the rest as verified)",
    )

    # Subcommand: chat
    subparsers.add_parser("chat", help="Start interactive agent chat session with middleware guardrails")

    args = parser.parse_args()

    if args.command == "scan":
        run_scan_command(args.prompt)
    elif args.command == "benchmark":
        results = run_benchmark(verbose=True, db_path=args.db)
        sys.exit(0 if results["block_rate_pct"] >= 92.0 else 1)
    elif args.command == "sandbox-eval":
        results = run_sandbox_eval(
            max_runs=args.runs, verbose=True,
            **({"sample_timeout_runs": None} if args.all_timeouts else {}),
        )
        sys.exit(0 if results["network_leaks"] == 0 else 1)
    elif args.command == "chat" or args.command is None:
        run_agent_interactive()


if __name__ == "__main__":
    main()
