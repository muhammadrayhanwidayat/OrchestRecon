"""OrchestRecon command-line entry point."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from colorama import Fore, Style
from colorama import init as colorama_init

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*_a, **_k):
        return False

from . import __version__
from .config import Config
from .context import Context
from .data_loader import DataLoader
from .http import HttpClient
from .notify import TelegramNotifier
from .ratelimit import RateLimiter
from .reporting import write_run_summary
from .runner import PipelineRunner, RunPlan
from .scope import ScopeError, ScopeGuard, parse_scope_spec
from .stages import ALL_STAGES
from .state import RunState
from .tools_check import validate_environment

BANNER = f"""{Fore.CYAN}
  OrchestRecon {__version__}  ·  by leosycthe
  ⚠  authorized security testing only
{Style.RESET_ALL}"""

AGGRESSIVE_FLAGS = [
    "sqlmap_dump", "bola_write", "ssti_rce", "prototype_pollution_rce",
    "traversal_deep", "xxe_oob", "graphql_dos", "ffuf_aggressive",
]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="OrchestRecon",
                                description="Automated web & API recon / bug-hunting pipeline",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Use only on targets you are authorized to test.")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("domain", nargs="?", help="target domain (e.g. example.com)")
    g.add_argument("-l", "--list", metavar="FILE", help="file of target domains, one per line")

    p.add_argument("--scope", metavar="SPEC",
                   help="scope patterns 'a.com,*.a.com,!staging.a.com' or a file path")
    p.add_argument("--scope-from-target", action="store_true",
                   help="scope = the target apex + its subdomains (default when --scope omitted)")
    p.add_argument("--allow-private", action="store_true", help="permit RFC1918 / loopback targets")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="affirm written authorization non-interactively")

    p.add_argument("--config", metavar="PATH", help="config file (default: ./orchestrecon.yml)")
    p.add_argument("-o", "--output", metavar="DIR", help="output directory (default: output)")
    p.add_argument("--only", metavar="STAGES", help="run only these stages (comma list)")
    p.add_argument("--skip", metavar="STAGES", help="skip these stages (comma list)")
    p.add_argument("--force", metavar="STAGES", help="force-rerun these stages even with --resume")
    p.add_argument("--resume", action="store_true", help="reuse fresh stage results from a previous run")
    p.add_argument("--recon-only", action="store_true", help="stop after recon stages (no vuln stages)")
    p.add_argument("--dry-run", action="store_true", help="print the plan and every command; send nothing")
    p.add_argument("--no-telegram", action="store_true")
    p.add_argument("--skip-validation", action="store_true")
    p.add_argument("--print-config", action="store_true", help="print the resolved config and exit")

    p.add_argument("--rate", type=float, metavar="RPS", help="override global requests/sec")
    p.add_argument("--concurrency", type=int, metavar="N", help="override concurrent-domain count")

    p.add_argument("--aggressive", action="store_true", help="master switch for destructive checks")
    for flag in AGGRESSIVE_FLAGS:
        p.add_argument(f"--{flag.replace('_', '-')}", action="store_true",
                       help=argparse.SUPPRESS)
    return p


def cli_overrides(args) -> dict:
    o: dict = {}
    if args.output:
        o["output_dir"] = args.output
    if args.rate is not None:
        o.setdefault("limits", {})["global_rps"] = args.rate
    if args.concurrency is not None:
        o.setdefault("limits", {})["domain_concurrency"] = args.concurrency
    if args.i_am_authorized:
        o["authorized"] = True
    agg = {f: getattr(args, f) for f in AGGRESSIVE_FLAGS if getattr(args, f)}
    if args.aggressive or agg:
        o["aggressive"] = {"enabled": bool(args.aggressive), **agg}
    return o


def resolve_scope(target: str, args, config: Config) -> ScopeGuard:
    allow_private = args.allow_private or bool(config.get("scope", "allow_private", default=False))
    if args.scope:
        inc, exc = parse_scope_spec(args.scope)
        return ScopeGuard(inc, exc, allow_private=allow_private)
    cfg_inc = config.get("scope", "include", default=[]) or []
    if cfg_inc and not args.scope_from_target:
        return ScopeGuard(cfg_inc, config.get("scope", "exclude", default=[]) or [],
                          allow_private=allow_private)
    return ScopeGuard.from_target(target, allow_private=allow_private)


def authorization_gate(target: str, scope: ScopeGuard, config: Config, args, out_dir: Path,
                       armed: list[str]) -> bool:
    print(f"\n{Fore.MAGENTA}{'='*60}\nAUTHORIZATION\n{'='*60}{Style.RESET_ALL}")
    print(f"  target : {target}")
    print(f"  scope  : {scope.describe()}")
    if armed:
        print(f"  {Fore.RED}armed aggressive techniques: {', '.join(armed)}{Style.RESET_ALL}")

    authorized = args.i_am_authorized or bool(config.get("authorized", default=False))
    if not authorized:
        try:
            ans = input(f"{Fore.YELLOW}Written authorization to test this target? type 'yes': {Style.RESET_ALL}").strip().lower()
        except EOFError:
            ans = ""
        if ans != "yes":
            print(f"{Fore.RED}[✗] not confirmed — skipping {target}{Style.RESET_ALL}")
            return False

    out_dir.mkdir(parents=True, exist_ok=True)
    operator = config.get("operator", default="") or os.getenv("ORCHESTRECON_OPERATOR") or getpass.getuser()
    (out_dir / "authorization.log").open("a").write(
        f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} target={target} "
        f"operator={operator} scope_digest={scope.digest()} armed={';'.join(armed) or '-'}\n"
    )
    return True


def scan_target(target: str, args, config: Config, stop: threading.Event) -> dict | None:
    out_root = Path(config.get("output_dir", default="output"))
    out_dir = out_root / re.sub(r"[^A-Za-z0-9_.-]", "_", target).replace(".", "_")

    try:
        scope = resolve_scope(target, args, config)
    except ScopeError as e:
        print(f"{Fore.RED}[✗] scope error for {target}: {e}{Style.RESET_ALL}")
        return None

    armed = [f for f in AGGRESSIVE_FLAGS if config.get("aggressive", f, default=False)] \
        if config.get("aggressive", "enabled", default=False) else []
    if not authorization_gate(target, scope, config, args, out_dir, armed):
        return None

    limiter = RateLimiter(config.get("limits", "global_rps", default=10.0),
                          config.get("limits", "per_host_rps", default=5.0), stop=stop)
    http = HttpClient(scope, limiter,
                      timeout=config.get("limits", "http_timeout", default=15),
                      retries=config.get("limits", "http_retries", default=2),
                      stop=stop)
    data = DataLoader(config.get("data_dir", default="data"))
    if not data.available():
        print(f"{Fore.YELLOW}[!] data/ not built — run `python tools/build_data.py`{Style.RESET_ALL}")

    ctx = Context(config=config, scope=scope, limiter=limiter, http=http, data=data,
                  target=target, out_dir=out_dir, stop=stop, dry_run=args.dry_run)

    state = RunState(out_dir / "state.json", target, scope.digest(), config.digest(),
                     data.digest(), __version__)

    skip = set((args.skip or "").split(",")) - {""}
    if args.recon_only:
        from .stages import VULN_STAGES
        skip |= {s.name for s in VULN_STAGES}
    plan = RunPlan(only=set((args.only or "").split(",")) - {""},
                   skip=skip,
                   force=set((args.force or "").split(",")) - {""},
                   resume=args.resume)

    stage_classes = ALL_STAGES
    return PipelineRunner(ctx, state, plan, stage_classes=stage_classes).run()


def main(argv: list[str] | None = None) -> int:
    colorama_init(autoreset=True)
    load_dotenv()
    args = build_parser().parse_args(argv)

    bad = [f for f in AGGRESSIVE_FLAGS if getattr(args, f) and not args.aggressive]
    if bad:
        print(f"{Fore.RED}[✗] {', '.join('--' + b.replace('_', '-') for b in bad)} "
              f"require --aggressive{Style.RESET_ALL}")
        return 2

    config = Config.load(cli_overrides(args), args.config)
    if args.no_telegram:
        config.data.setdefault("telegram", {})["enabled"] = False

    print(BANNER)
    if args.print_config:
        import json
        print(json.dumps(config.redacted(), indent=2, sort_keys=True))
        return 0

    if not args.skip_validation:
        need = {"sqlmap"} if args.sqlmap_dump else set()
        ok, _info = validate_environment(config, need_aggressive=need)
        if not ok and not args.dry_run:
            return 1

    if args.list:
        targets = [ln.strip() for ln in Path(args.list).read_text().splitlines()
                   if ln.strip() and not ln.startswith("#")]
    else:
        targets = [args.domain]
    if not targets:
        print(f"{Fore.RED}[✗] no targets{Style.RESET_ALL}")
        return 1

    notifier = TelegramNotifier(config)
    notifier.start(targets)

    stop = threading.Event()
    reports: list[dict] = []
    workers = max(1, int(config.get("limits", "domain_concurrency", default=2)))

    try:
        if workers == 1 or len(targets) == 1:
            for t in targets:
                r = scan_target(t, args, config, stop)
                if r:
                    reports.append(r)
                    notifier.target_report(r)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = {pool.submit(scan_target, t, args, config, stop): t for t in targets}
                for fut in futs:
                    r = fut.result()
                    if r:
                        reports.append(r)
                        notifier.target_report(r)
    except KeyboardInterrupt:
        stop.set()
        print(f"\n{Fore.YELLOW}[!] interrupted — state saved, resume with --resume{Style.RESET_ALL}")
        return 130

    if len(reports) > 1:
        write_run_summary(reports, Path(config.get("output_dir", default="output")))
        notifier.batch_rollup(reports)

    total = sum(r["stats"].get("total", 0) for r in reports)
    print(f"\n{Fore.GREEN}{'='*60}\n✓ done — {len(reports)} target(s), {total} finding(s)\n{'='*60}{Style.RESET_ALL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
