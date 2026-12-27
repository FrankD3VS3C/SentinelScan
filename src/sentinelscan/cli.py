from importlib.metadata import version as package_version
from pathlib import Path

import typer

from sentinelscan.client import ScanRequestError
from sentinelscan.reports.json import generate_json_report
from sentinelscan.scanner import scan_target

app = typer.Typer(
    name="sentinelscan",
    help="Passive web security configuration scanner.",
    no_args_is_help=True,
)

OUTPUT_OPTION = typer.Option(
    None,
    "--output",
    "-o",
    help="Save the scan report as a JSON file.",
)


def version_callback(value: bool) -> None:
    """Display the installed package version."""
    if value:
        typer.echo(f"SentinelScan {package_version('sentinelscan')}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=version_callback,
        is_eager=True,
        help="Show the installed version and exit.",
    ),
) -> None:
    """SentinelScan: passive web security configuration scanner."""


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="Authorized HTTP(S) target to scan.",
    ),
    output: Path | None = OUTPUT_OPTION,
) -> None:
    """Run passive security checks against a target."""
    try:
        result = scan_target(target)
    except (ScanRequestError, ValueError) as exc:
        typer.echo(f"Scan failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if output is not None:
        try:
            output.write_text(
                generate_json_report(result) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            typer.echo(f"Could not save report: {exc}", err=True)
            raise typer.Exit(code=1) from exc

        typer.echo(f"Report saved to: {output}")
        return

    typer.echo(f"\nSentinelScan report: {result.target}\n")

    if not result.findings:
        typer.echo("No missing security headers detected.")
        return

    typer.echo(f"Findings: {len(result.findings)}\n")

    for finding in result.findings:
        typer.echo(f"[{finding.severity.value.upper()}] {finding.title}")
        typer.echo(f"  ID: {finding.check_id}")
        typer.echo(f"  {finding.description}")
        typer.echo(f"  Recommendation: {finding.recommendation}\n")
