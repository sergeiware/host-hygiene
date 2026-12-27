"""The host-hygiene command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from host_hygiene import __version__, delete, health, indexer, measure, owner, state, trigger
from host_hygiene.config import Config, ConfigError, current_platform, load
from host_hygiene.run import PassResult, record, run_pass
from host_hygiene.schedule import api as schedule_api

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3
FALLBACKS = ("cron", "hook")
SCHEDULE = "schedule"


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def _config(args: argparse.Namespace) -> Config:
    return load(args.config, profile=args.profile)


def _config_for_installed(args: argparse.Namespace) -> Config:
    base = _config(args)
    if args.profile is not None:
        return base
    found = state.scheduler_record(base.package.state_dir)
    if not isinstance(found.value, dict):
        return base
    installed = found.value.get("profile")
    if not isinstance(installed, str) or not installed:
        return base
    try:
        return load(args.config, profile=installed)
    except ConfigError:
        return base


def _cmd_run(args: argparse.Namespace) -> int:
    config = _config(args)
    if args.pass_name not in config.passes:
        print(f"host-hygiene: unknown pass {args.pass_name!r}", file=sys.stderr)
        return EXIT_USAGE
    events = None if args.dry_run else trigger.drain_ready(config, skip=args.pass_name)
    item = config.passes[args.pass_name]
    if args.scheduled and health.fresh_for_schedule(config, item, time.time()):
        skipped = PassResult(
            args.pass_name, "skipped-fresh", SCHEDULE, args.dry_run, time.time(), reason="fresh"
        )
        value = record(config, skipped).as_json()
        if events is not None:
            value["events"] = events
        _print(value)
        return EXIT_OK
    started_by = SCHEDULE if args.scheduled else "manual"
    result = run_pass(config, args.pass_name, dry_run=args.dry_run, trigger=started_by)
    value = result.as_json()
    if events is not None:
        value["events"] = events
        value["deferred_ran"] = trigger.run_deferred(config, skip=args.pass_name)
    _print(value)
    return result.exit_code


def _cmd_event(args: argparse.Namespace) -> int:
    if args.pid is not None and args.pid <= 0:
        print("host-hygiene: --pid must be a positive integer", file=sys.stderr)
        return EXIT_USAGE
    if args.path is not None and ("\x00" in args.path or not os.path.isabs(args.path)):
        print("host-hygiene: --path must be an absolute path", file=sys.stderr)
        return EXIT_USAGE
    config = _config(args)
    result = trigger.on_event(args.kind, config=config, path=args.path, pid=args.pid)
    _print(result.as_json())
    return result.exit_code


def _scratch_base(config: Config, name: str | None) -> Path | None:
    if name is not None:
        item = config.roots.get(name)
        return None if item is None else item.path
    for klass in config.classes.values():
        if klass.kind == "owner-root" and klass.roots:
            return config.roots[klass.roots[0]].path
    item = config.roots.get("tmp")
    return None if item is None else item.path


def _cmd_scratch_root(args: argparse.Namespace) -> int:
    config = _config(args)
    base = _scratch_base(config, args.root)
    if base is None:
        print("host-hygiene: no [[root]] to create the scratch root under", file=sys.stderr)
        return EXIT_USAGE
    pid = args.owner_pid if args.owner_pid is not None else os.getppid()
    broker_ref = None
    if args.broker_ref_file is not None:
        try:
            broker_ref = json.loads(Path(args.broker_ref_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"host-hygiene: --broker-ref-file unreadable: {error}", file=sys.stderr)
            return EXIT_USAGE
    try:
        path = owner.create_root(
            base, label=args.label, pid=pid, producer="host-hygiene-cli", broker_ref=broker_ref
        )
    except owner.OwnerError as error:
        print(f"host-hygiene: {error}", file=sys.stderr)
        return EXIT_USAGE
    print(path)
    return 0


def _write_record(config: Config, backend: str, reason: str) -> dict[str, Any]:
    value = {
        "backend": backend,
        "reason": reason,
        "profile": config.profile,
        "installed_at": time.time(),
        "passes": list(config.passes),
    }
    if not state.write_json(config.package.state_dir / state.SCHEDULER_RECORD, value):
        raise OSError("scheduler record not written")
    return value


def _hook_schedule(config: Config, action: str, pass_name: str | None) -> int:
    if action == "render":
        _print({"backend": "hook", "units": {}})
        return 0
    if action == "install":
        value = _write_record(config, "hook", config.package.scheduler_reason)
        _print({"installed": True, **value})
        return 0
    if action == "status":
        report = health.status(config, time.time())
        found = state.scheduler_record(config.package.state_dir)
        _print(
            {
                "backend": "hook",
                "installed": isinstance(found.value, dict),
                "passes": [p.as_json() for p in report.passes],
            }
        )
        return 0
    now = time.time()
    names = (
        [pass_name]
        if pass_name
        else [item.name for item in config.passes.values() if health.overdue(config, item, now)]
    )
    results = [run_pass(config, name, trigger="hook-due").as_json() for name in names]
    _print({"backend": "hook", "ran": results})
    failed = [r["pass"] for r in results if r["outcome"] == "failing"]
    if failed:
        print("host-hygiene: schedule kick failed: " + ", ".join(failed), file=sys.stderr)
        return 1
    return 0


def _unavailable(result: Any) -> str | None:
    if isinstance(result, dict):
        text = str(result.get("state", ""))
        if result.get("exit_code") == EXIT_UNAVAILABLE or text.startswith("unavailable"):
            return text or "unavailable"
    return None


def _fallback_failure(result: Any) -> str | None:
    if not isinstance(result, dict):
        return "no result"
    unavailable = _unavailable(result)
    if unavailable is not None:
        return unavailable
    if result.get("exit_code", 0) != 0 or result.get("state") not in ("installed", "unchanged"):
        reason = result.get("reason") or ""
        return f"{result.get('state', 'failed')}: {reason}" if reason else str(result.get("state"))
    return None


def _native_fallback(config: Config, kind: str) -> str | None:
    if kind == "hook":
        units = schedule_api.native_units(config)
        if units:
            print(
                "host-hygiene: fallback hook refused: this package's native units are still"
                " on disk: " + ", ".join(units),
                file=sys.stderr,
            )
            return None
        _write_record(config, "hook", "fallback")
        return "fallback-hook"
    try:
        result = schedule_api.install(config, platform="cron")
    except (NotImplementedError, OSError, RuntimeError, ValueError) as error:
        print(f"host-hygiene: fallback cron failed: {error}", file=sys.stderr)
        return None
    failure = _fallback_failure(result)
    if failure is not None:
        print(f"host-hygiene: fallback cron failed: {failure}", file=sys.stderr)
        return None
    _write_record(config, "cron", "fallback")
    return "fallback-cron"


def _remove_every_mechanism(config: Config) -> int:
    try:
        result = schedule_api.remove(config)
    except (NotImplementedError, OSError, RuntimeError, ValueError) as error:
        print(f"host-hygiene: schedule remove failed: {error}", file=sys.stderr)
        return 1
    record = config.package.state_dir / state.SCHEDULER_RECORD
    failed = result.get("exit_code", 0) != 0
    record_removed = False
    if not failed and os.path.lexists(record):
        record_removed = delete.remove_state_file(record, record.parent)
        if not record_removed:
            failed = True
            result["reason"] = f"the scheduler record could not be removed: {record}"
    result["record_removed"] = record_removed
    if record_removed and result.get("state") == "unchanged":
        result["state"] = "removed"
    if failed:
        result.update(state="failed", exit_code=1)
        print(f"host-hygiene: schedule remove failed: {result.get('reason')}", file=sys.stderr)
    _print(result)
    return 1 if failed else 0


def _cmd_schedule(args: argparse.Namespace) -> int:
    config = (
        _config_for_installed(args)
        if args.action in ("status", "kick", "remove")
        else _config(args)
    )
    if args.pass_name is not None and args.pass_name not in config.passes:
        print(f"host-hygiene: unknown pass {args.pass_name!r}", file=sys.stderr)
        return EXIT_USAGE
    fallbacks = [f for f in (args.fallback or "").split(",") if f]
    if any(f not in FALLBACKS for f in fallbacks):
        print(f"host-hygiene: --fallback takes {','.join(FALLBACKS)}", file=sys.stderr)
        return EXIT_USAGE
    target = args.platform or config.platform or current_platform()
    if target == "windows":
        fallbacks = [f for f in fallbacks if f != "cron"]
    if args.action == "remove":
        return _remove_every_mechanism(config)
    fallback_hook = state.backend(config) == "hook" and args.action != "install"
    if config.package.scheduler == "hook" or fallback_hook:
        return _hook_schedule(config, args.action, args.pass_name)
    try:
        if args.action == "render":
            result: Any = schedule_api.render(config, platform=args.platform)
        elif args.action == "kick":
            result = schedule_api.kick(config, args.pass_name)
        else:
            result = getattr(schedule_api, args.action)(config)
    except NotImplementedError:
        result = {"state": "unavailable(not-implemented)", "exit_code": EXIT_UNAVAILABLE}
    except (OSError, RuntimeError, ValueError) as error:
        print(f"host-hygiene: schedule {args.action} failed: {error}", file=sys.stderr)
        return 1
    reason = _unavailable(result)
    if reason is not None:
        if args.action == "install":
            for kind in fallbacks:
                outcome = _native_fallback(config, kind)
                if outcome is not None:
                    print(f"state={outcome} reason={reason}")
                    return 0
        print(reason)
        return EXIT_UNAVAILABLE
    succeeded = not isinstance(result, dict) or result.get("exit_code", 0) == 0
    if args.action == "install" and succeeded:
        _write_record(config, "native", "")
    _print(result)
    if isinstance(result, dict) and isinstance(result.get("exit_code"), int):
        return result["exit_code"]
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    config = _config_for_installed(args)
    report = health.status(config, time.time())
    if args.json:
        _print(report.as_json())
    else:
        for row in report.passes:
            print(f"{row.name}\t{row.verdict}\tlast_success={row.last_success}")
            cause = row.residency_unknown
            if cause:
                print("  residency unknown: these processes could not be read")
                for item in cause.get("processes", []):
                    denied = item.get("denied", "unknown")
                    print(f"    pid {item['pid']}\t{item['name']}\t{item['exe']}\tdenied {denied}")
                if cause.get("more"):
                    print(f"    and {cause['more']} more")
                print(f"  {cause.get('hint', '')}")
        for row in report.chunking:
            print(f"chunking\t{row['path']}\tentries_left={row.get('entries_left')}")
        if report.gate is not None and report.gate["defer"]:
            gate = report.gate
            print(f"gate\tdeferred\tverdict={gate['verdict']}\thold={gate['hold']}\tnot walked")
    return report.exit_code


def _cmd_measure(args: argparse.Namespace) -> int:
    reading = measure.read(args.path)
    if args.json:
        _print(reading.as_json())
    else:
        print(
            f"{reading.path}\t{reading.status}\tbytes={reading.bytes_pct:.1f}%\t"
            f"pressure={reading.pressure_pct:.1f}%\t{reading.reason}"
        )
    return 0 if reading.status == "ok" else 1


def _cmd_config(args: argparse.Namespace) -> int:
    config = _config(args)
    _print({"ok": True, "effective": config.effective_json()})
    return 0


def _cmd_indexer(args: argparse.Namespace) -> int:
    platform = args.platform or indexer.current_platform()
    try:
        wanted = indexer.load_paths(args.config, platform, args.profile)
        plan = indexer.make_plan(
            platform,
            wanted,
            plist=args.plist,
            include_missing=args.include_missing,
        )
        if args.action == "apply" and not args.dry_run:
            try:
                result = indexer.apply_plan(plan, plist=args.plist, restart=not args.no_restart)
            except PermissionError:
                print("host-hygiene: needs root. Run:", file=sys.stderr)
                print(f"  {indexer.sudo_command(sys.argv[1:])}", file=sys.stderr)
                return EXIT_UNAVAILABLE
            _print({**plan.as_json(), **result})
            return 0
    except indexer.IndexerError as error:
        print(f"host-hygiene: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    _print(plan.as_json())
    return 0 if args.action == "plan" or plan.clean else 1


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, default=None)
    common.add_argument("--profile", default=None)
    top = argparse.ArgumentParser(prog="host-hygiene")
    top.add_argument("--version", action="version", version=f"host-hygiene {__version__}")
    commands = top.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", parents=[common])
    run.add_argument("--pass", dest="pass_name", required=True)
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("--scheduled", action="store_true", help=argparse.SUPPRESS)
    run.set_defaults(handler=_cmd_run)

    event = commands.add_parser("event", parents=[common])
    event.add_argument("kind")
    event.add_argument("--path", default=None)
    event.add_argument("--pid", type=int, default=None)
    event.set_defaults(handler=_cmd_event)

    scratch = commands.add_parser("scratch-root", parents=[common])
    scratch.add_argument("--label", required=True)
    scratch.add_argument("--owner-pid", type=int, default=None)
    scratch.add_argument("--root", default=None)
    scratch.add_argument("--broker-ref-file", type=Path, default=None)
    scratch.set_defaults(handler=_cmd_scratch_root)

    schedule = commands.add_parser("schedule", parents=[common])
    schedule.add_argument("action", choices=["render", "install", "remove", "status", "kick"])
    schedule.add_argument("--pass", dest="pass_name", default=None)
    schedule.add_argument("--platform", choices=["linux", "macos", "windows"], default=None)
    schedule.add_argument("--fallback", default=None)
    schedule.set_defaults(handler=_cmd_schedule)

    status = commands.add_parser("status", parents=[common])
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=_cmd_status)

    measure_cmd = commands.add_parser("measure", parents=[common])
    measure_cmd.add_argument("path")
    measure_cmd.add_argument("--json", action="store_true")
    measure_cmd.set_defaults(handler=_cmd_measure)

    config_cmd = commands.add_parser("config", parents=[common])
    config_cmd.add_argument("action", choices=["check"])
    config_cmd.set_defaults(handler=_cmd_config)
    indexer_cmd = commands.add_parser("indexer", help="manage OS file-indexer exclusions")
    indexer_cmd.add_argument("action", choices=["plan", "apply", "status"])
    indexer_cmd.add_argument("-c", "--config", type=Path, default=None, help="exclusion list TOML")
    indexer_cmd.add_argument("-p", "--profile", default=None, help="machine profile overlay")
    indexer_cmd.add_argument("-P", "--platform", choices=indexer.PLATFORMS, default=None)
    indexer_cmd.add_argument("-n", "--dry-run", action="store_true", help="apply: change nothing")
    indexer_cmd.add_argument("-m", "--include-missing", action="store_true")
    indexer_cmd.add_argument("-N", "--no-restart", action="store_true", help="skip mds restart")
    indexer_cmd.add_argument(
        "--plist", type=Path, default=indexer.MACOS_PLIST, help=argparse.SUPPRESS
    )
    indexer_cmd.set_defaults(handler=_cmd_indexer)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.handler(args)
    except ConfigError as error:
        print("host-hygiene: config refused:", file=sys.stderr)
        for problem in error.problems:
            print(f"  {problem}", file=sys.stderr)
        return EXIT_USAGE
