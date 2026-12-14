#!/usr/bin/env python3
"""Normalize local journald, CloudTrail event lines, or app audit files to JSON Lines."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

MAX_LINE = 65_536
MAX_DIAGNOSTICS = 8


def string(obj, field):
    v = obj.get(field)
    if not isinstance(v, str) or not 1 <= len(v.strip()) <= 160:
        raise ValueError(f"missing or invalid {field}")
    return v.strip()


def ts(obj, field):
    value = string(obj, field).replace("Z", "+00:00")
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError(f"invalid {field} timestamp") from None
    if result.utcoffset() is None:
        raise ValueError(f"{field} needs a UTC offset")
    return result


def journal_timestamp(obj):
    value = obj.get("__REALTIME_TIMESTAMP")
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 18:
        value = int(value)
    if type(value) is not int or not 0 <= value <= 4_102_444_799_999_999:
        raise ValueError("invalid journal timestamp (expected epoch microseconds)")
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)


def normalize(row, format_, source_overlay=None, asset_overlay=None):
    if not isinstance(row, dict):
        raise ValueError("expected a JSON object")
    asset = None
    if format_ == "journal":
        at = journal_timestamp(row)
        id_ = string(row, "__CURSOR")
        if not asset_overlay:
            asset = string(row, "_HOSTNAME")
        # Service identifier only; never copy MESSAGE (can contain credentials).
        action = "journal:" + string(row, "SYSLOG_IDENTIFIER")
    elif format_ == "cloudtrail":
        at = ts(row, "eventTime")
        id_ = string(row, "eventID")
        prefix = string(row, "eventSource")
        if not asset_overlay:
            asset = prefix
        action = string(row, "eventName")
    elif format_ == "app":
        at = ts(row, "time")
        id_ = string(row, "id")
        if not asset_overlay:
            asset = string(row, "host")
        action = string(row, "action")
    else:
        raise ValueError("unknown format")
    if len(action) > 160:
        raise ValueError("action exceeds output field limit")
    return {"timestamp": at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": source_overlay or format_, "event_id": id_,
            "asset": asset_overlay or asset, "action": action}


def convert(stream, output, errors, format_, source, asset):
    cursor = 0
    skipped = 0
    normalized = 0
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        cursor += 1
        if len(line) > MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_LINE + 1)
            issue = "record exceeds byte limit"
        elif not line.strip():
            continue
        else:
            try:
                row = normalize(json.loads(line), format_, source, asset)
            except json.JSONDecodeError:
                issue = "invalid JSON"
            except UnicodeError:
                issue = "invalid Unicode input"
            except (TypeError, OverflowError, RecursionError):
                issue = "invalid record shape"
            except ValueError as exc:
                issue = str(exc)
            else:
                output.write(json.dumps(row, sort_keys=True) + "\n")
                normalized += 1
                continue
        skipped += 1
        if skipped <= MAX_DIAGNOSTICS:
            errors.write(f"Line {cursor}: {issue}\n")
    errors.write(f"Normalized {normalized} records; skipped {skipped}.\n")
    return 1 if skipped else 0


def bounded_label(arg):
    try:
        return string({"label": arg}, "label")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", help="JSON Lines path, or - to read stdin")
    p.add_argument("--format", choices=("journal", "cloudtrail", "app"), required=True)
    p.add_argument("--source", type=bounded_label, help="override source identifier")
    p.add_argument("--asset", type=bounded_label, help="override asset label")
    args = p.parse_args(argv)
    try:
        if args.input == "-":
            return convert(sys.stdin.buffer, sys.stdout, sys.stderr, args.format, args.source, args.asset)
        with Path(args.input).open("rb") as stream:
            return convert(stream, sys.stdout, sys.stderr, args.format, args.source, args.asset)
    except OSError as exc:
        print(f"Normalization stopped: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
