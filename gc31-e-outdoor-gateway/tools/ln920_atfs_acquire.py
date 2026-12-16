#!/usr/bin/env python3
"""Binary-safe acquisition through the Telit LN920 AT filesystem service."""

import argparse
import json
import sys
import os
import pathlib
import tempfile
import time
import hashlib


class AcquisitionError(RuntimeError):
    """A complete, verified payload could not be acquired."""


class FramingError(AcquisitionError, ValueError):
    """The modem response did not match the expected AT framing."""


def build_read_command(remote_path: str) -> bytes:
    if not remote_path.startswith("/") or any(
        character in remote_path for character in ('"', "\r", "\n")
    ):
        raise ValueError("remote path must be absolute and AT-command safe")
    return f'AT#M2MREAD="{remote_path}"'.encode("ascii")


def parse_at_read_response(response: bytes, command: bytes, expected_size: int) -> bytes:
    marker = command + b"\r\r\n<<<"
    marker_offset = response.find(marker)
    if marker_offset < 0:
        raise FramingError("AT read marker not found")

    payload_offset = marker_offset + len(marker)
    payload_end = payload_offset + expected_size
    if len(response) < payload_end:
        raise FramingError("payload is shorter than expected")

    payload = response[payload_offset:payload_end]
    suffix = response[payload_end:]
    if not suffix.startswith(b"\r\nOK\r\n"):
        raise FramingError("AT success suffix not found after expected payload")
    return payload


def acquire_from_port(port, remote_path: str, expected_size: int, timeout: float) -> bytes:
    if expected_size < 0:
        raise ValueError("expected size must be non-negative")
    command = build_read_command(remote_path)
    expected_response_size = len(command) + len(b"\r\r\n<<<") + expected_size + len(
        b"\r\nOK\r\n"
    )

    port.reset_input_buffer()
    port.write(command + b"\r")
    port.flush()

    response = bytearray()
    deadline = time.monotonic() + timeout
    while len(response) < expected_response_size and time.monotonic() < deadline:
        chunk = port.read(expected_response_size - len(response))
        if chunk:
            response.extend(chunk)
    if len(response) < expected_response_size:
        raise AcquisitionError(
            f"timed out after receiving {len(response)} response bytes"
        )
    return parse_at_read_response(bytes(response), command, expected_size)


def write_payload_atomic(destination: pathlib.Path, payload: bytes) -> None:
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(destination)

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=destination.parent, prefix=f".{destination.name}.", delete=False
        ) as temporary:
            temporary_path = pathlib.Path(temporary.name)
            temporary.write(payload)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.link(temporary_path, destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def build_result(
    remote_path: str, expected_size: int, payload: bytes, elapsed_seconds: float
) -> dict:
    return {
        "remote_path": remote_path,
        "expected_size": expected_size,
        "actual_size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "elapsed_seconds": elapsed_seconds,
        "framing_valid": True,
    }


def transact_text(port, command: bytes, timeout: float) -> bytes:
    port.reset_input_buffer()
    port.write(command + b"\r")
    port.flush()
    response = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = port.read(4096)
        if chunk:
            response.extend(chunk)
            if response.endswith((b"\r\nOK\r\n", b"\r\nERROR\r\n")):
                return bytes(response)
    raise AcquisitionError(f"timed out waiting for response to {command!r}")


def restore_working_directory(port, timeout: float) -> None:
    change = transact_text(port, b'AT#M2MCHDIR="/data/azc/mod"', timeout)
    query = transact_text(port, b"AT#M2MCHDIR?", timeout)
    if not change.endswith(b"\r\nOK\r\n") or not (
        b'#M2MCHDIR: "/data/azc/mod"' in query
        and query.endswith(b"\r\nOK\r\n")
    ):
        raise AcquisitionError("AT filesystem working-directory restore failed")


def run_acquisition(
    port,
    remote_path: str,
    expected_size: int,
    destination: pathlib.Path,
    timeout: float,
) -> dict:
    started = time.monotonic()
    try:
        payload = acquire_from_port(port, remote_path, expected_size, timeout)
    finally:
        restore_working_directory(port, timeout)

    write_payload_atomic(destination, payload)
    result = build_result(
        remote_path, expected_size, payload, time.monotonic() - started
    )
    result["output"] = str(destination)
    result["working_directory_restored"] = True
    return result


def parse_cli_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="/dev/ttyUSB2")
    parser.add_argument("--remote", required=True)
    parser.add_argument("--size", required=True, type=int)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--timeout", default=30.0, type=float)
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_cli_args(argv)
    try:
        import serial

        with serial.Serial(
            args.port,
            115200,
            timeout=0.1,
            write_timeout=2,
            exclusive=True,
        ) as port:
            result = run_acquisition(
                port, args.remote, args.size, args.output, args.timeout
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        print(
            json.dumps(
                {"error": type(error).__name__, "detail": str(error)},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
