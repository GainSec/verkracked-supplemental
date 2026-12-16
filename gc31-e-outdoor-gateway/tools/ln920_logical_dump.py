#!/usr/bin/env python3
"""Resume a read-only LN920 logical-file acquisition from a JSONL manifest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def install_exclusive(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with source.open("rb") as input_file, os.fdopen(descriptor, "wb") as output_file:
            descriptor = -1
            shutil.copyfileobj(input_file, output_file, 1024 * 1024)
            output_file.flush()
            os.fsync(output_file.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def emit(event: str, **fields) -> None:
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--acquirer", type=Path, required=True)
    parser.add_argument("--port", default="/dev/ttyUSB4")
    parser.add_argument("--stage-directory", type=Path, default=Path("/tmp"))
    parser.add_argument("--start-at", type=int, default=1)
    parser.add_argument("--skip-path", action="append", default=[])
    parser.add_argument("--skip-larger-than", type=int)
    parser.add_argument("--continue-on-error", action="store_true")
    parser.add_argument(
        "--extended", action="store_true",
        help="use chunked AT#M2MREADEXT acquisition instead of AT#M2MREAD",
    )
    args = parser.parse_args(argv)

    entries = [json.loads(line) for line in args.manifest.read_text().splitlines() if line]
    selected = [entry for entry in entries if entry.get("type") == "file"]
    emit("run_begin", files=len(selected), logical_bytes=sum(x["size"] for x in selected))

    for index, entry in enumerate(selected, 1):
        remote = entry["path"]
        size = int(entry["size"])
        destination = args.destination / remote.lstrip("/")
        if index < args.start_at:
            continue
        if remote in args.skip_path:
            emit("file_skipped", index=index, path=remote, reason="operator-listed")
            continue
        if args.skip_larger_than is not None and size > args.skip_larger_than:
            emit(
                "file_skipped", index=index, path=remote, size=size,
                reason=f"larger-than-{args.skip_larger_than}",
            )
            continue
        if destination.exists():
            if destination.stat().st_size != size:
                emit("file_error", index=index, path=remote, reason="existing-size-mismatch")
                return 1
            emit("file_existing", index=index, path=remote, size=size, sha256=sha256_file(destination))
            continue

        stage = args.stage_directory / f"ln920-logical-stage-{index:04d}.bin"
        stage.unlink(missing_ok=True)
        timeout = max(45.0, (size / 7000.0) + 30.0)
        emit("file_begin", index=index, total=len(selected), path=remote, size=size, timeout=timeout)
        command = [sys.executable, str(args.acquirer), "--port", args.port,
                   "--remote", remote, "--size", str(size),
                   "--output", str(stage)]
        if args.extended:
            command += ["--chunk-size", "4096", "--timeout", "10"]
        else:
            command += ["--timeout", str(timeout)]
        completed = subprocess.run(command, text=True, capture_output=True)
        if completed.returncode != 0:
            emit(
                "file_error", index=index, path=remote, returncode=completed.returncode,
                stdout=completed.stdout.strip(), stderr=completed.stderr.strip(),
            )
            if args.continue_on_error:
                continue
            return 1
        result = json.loads(completed.stdout)
        if stage.stat().st_size != size or sha256_file(stage) != result["sha256"]:
            emit("file_error", index=index, path=remote, reason="stage-validation-failed")
            return 1
        install_exclusive(stage, destination)
        stage.unlink()
        emit("file_end", index=index, path=remote, size=size, sha256=result["sha256"], acquisition=result)

    emit("run_end")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
