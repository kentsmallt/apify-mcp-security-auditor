"""Apify Actor entrypoint with Pay-Per-Event (PPE) charging and local CLI fallback."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from .auditor import audit_batch
from .samples import DEFAULT_TARGETS

EVENT_NAME = "audit-result"


def _targets(inp: dict[str, Any]) -> list[Any]:
    val = inp.get("targets")
    items: list[Any] = []
    if isinstance(val, str):
        items = [val]
    elif isinstance(val, list):
        items = list(val)
    elif isinstance(val, dict):
        items = [val]
    items = [i for i in items if not (isinstance(i, str) and not i.strip())]
    return items or list(DEFAULT_TARGETS)


async def _audit(inp: dict[str, Any]) -> list[dict[str, Any]]:
    return await audit_batch(
        _targets(inp),
        max_concurrency=int(inp.get("maxConcurrency", 5) or 5),
        timeout_seconds=float(inp.get("timeoutSeconds", 12) or 12),
    )


async def run_actor(actor_input: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Run the auditor.

    * ``actor_input`` given (local CLI / tests): standalone mode, results are only returned.
    * ``actor_input`` is ``None`` (Apify platform, or local ``python -m src`` with no args):
      run inside the Apify SDK, read the real Actor input (Console prefill / API / Task input)
      and push every audit result to the default dataset, charging PPE for billable rows.
    """
    try:
        from apify import Actor  # type: ignore
    except Exception:  # SDK missing locally -> standalone CLI mode
        Actor = None  # type: ignore

    if Actor is None or actor_input is not None:
        return await _audit(actor_input or {})

    async with Actor:
        inp = await Actor.get_input() or {}
        targets = _targets(inp)
        Actor.log.info(f"Auditing {len(targets)} MCP config target(s)...")
        try:
            results = await _audit(inp)
        except Exception as exc:  # FAILED = 0 guarantee
            Actor.log.warning(f"Batch audit error: {type(exc).__name__}")
            results = []
        charged = 0
        pushed = 0
        limit_reached = False
        for item in results:
            # Always persist every audit row to the default dataset first,
            # even after the user's PPE charge limit has been reached.
            await Actor.push_data(item)
            pushed += 1
            if not limit_reached and item.get("status") == "ok" and item.get("charged"):
                try:
                    res = await Actor.charge(event_name=EVENT_NAME, count=1)
                    charged += 1
                    if getattr(res, "event_charge_limit_reached", False):
                        limit_reached = True
                except Exception as exc:
                    Actor.log.debug(f"PPE charge skipped/local mode: {exc}")
        ok = sum(1 for r in results if r.get("status") == "ok")
        Actor.log.info(
            f"Completed: {ok}/{len(results)} audited, {pushed} saved to dataset, {charged} charged (0 failed runs)."
        )
        return results


def main() -> None:
    args = sys.argv[1:]
    if args:
        # Local CLI: audit the given files / inline JSON and print results to stdout.
        targets: list[Any] = []
        for a in args:
            p = Path(a)
            targets.append(p.read_text(encoding="utf-8") if not a.lstrip().startswith("{") and p.is_file() else a)
        results = asyncio.run(run_actor({"targets": targets}))
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        # Apify platform entrypoint (`python3 -m src`) and zero-config local run:
        # must go through the Apify SDK so results land in the default dataset.
        asyncio.run(run_actor())


if __name__ == "__main__":
    main()
