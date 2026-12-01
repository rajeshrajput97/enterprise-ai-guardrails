"""CLI entry point: python -m ai_guardrails screen|complete ..."""

from __future__ import annotations

import argparse
import json
import sys

from ai_guardrails.pipeline import GuardrailGateway


def _read_text(args: argparse.Namespace) -> str:
    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            return handle.read()
    if args.text:
        return " ".join(args.text)
    return sys.stdin.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enterprise AI guardrails gateway")
    sub = parser.add_subparsers(dest="command", required=True)

    screen = sub.add_parser("screen", help="Inspect text without calling the chat client")
    screen.add_argument("text", nargs="*", help="Text to screen")
    screen.add_argument("--file", help="Read text from a file")
    screen.add_argument(
        "--direction",
        choices=("inbound", "outbound"),
        default="inbound",
    )

    complete = sub.add_parser("complete", help="Screen, call the stub chat client, and filter output")
    complete.add_argument("text", nargs="*", help="Prompt to complete")
    complete.add_argument("--file", help="Read the prompt from a file")

    args = parser.parse_args(argv)
    text = _read_text(args).strip()
    if not text:
        parser.error("no input text")

    gateway = GuardrailGateway()
    if args.command == "screen":
        result = gateway.screen(text, direction=args.direction)
        payload = result.to_public_dict()
    else:
        payload = gateway.complete(text).to_public_dict()

    json.dump(payload, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if payload["decision"] != "block" else 2


if __name__ == "__main__":
    raise SystemExit(main())
