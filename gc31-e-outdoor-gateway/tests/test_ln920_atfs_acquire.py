import pathlib
import tempfile
import unittest

from tools.ln920_atfs_acquire import (
    AcquisitionError,
    FramingError,
    acquire_from_port,
    build_result,
    build_read_command,
    parse_at_read_response,
    parse_cli_args,
    restore_working_directory,
    run_acquisition,
    write_payload_atomic,
)


class FakeSerial:
    def __init__(self, response: bytes, chunk_size: int = 4):
        self.response = bytearray(response)
        self.chunk_size = chunk_size
        self.writes = []
        self.reset_called = False
        self.flush_called = False

    def reset_input_buffer(self):
        self.reset_called = True

    def write(self, data: bytes):
        self.writes.append(data)
        return len(data)

    def flush(self):
        self.flush_called = True

    def read(self, size: int) -> bytes:
        count = min(size, self.chunk_size, len(self.response))
        if count == 0:
            return b""
        result = bytes(self.response[:count])
        del self.response[:count]
        return result


class ScriptedSerial(FakeSerial):
    def __init__(self, responses):
        super().__init__(b"", chunk_size=4096)
        self.responses = list(responses)

    def write(self, data: bytes):
        result = super().write(data)
        self.response.extend(self.responses.pop(0))
        return result


class ParseAtReadResponseTests(unittest.TestCase):
    def test_extracts_payload_using_advertised_length(self):
        command = b'AT#M2MREAD="/boot/appsboot.mbn"'
        payload = b"\x00binary\r\nOK\r\n<<<inside\xff"
        response = command + b"\r\r\n<<<" + payload + b"\r\nOK\r\n"

        self.assertEqual(
            parse_at_read_response(response, command, len(payload)), payload
        )

    def test_preserves_empty_payload(self):
        command = b'AT#M2MREAD="/data/www/lighttpd.user"'
        response = command + b"\r\r\n<<<\r\nOK\r\n"

        self.assertEqual(parse_at_read_response(response, command, 0), b"")

    def test_rejects_short_payload(self):
        command = b'AT#M2MREAD="/short"'
        response = command + b"\r\r\n<<<abc\r\nOK\r\n"

        with self.assertRaisesRegex(FramingError, "shorter than expected"):
            parse_at_read_response(response, command, 10)

    def test_rejects_missing_marker(self):
        command = b'AT#M2MREAD="/missing"'
        response = command + b"\r\r\nERROR\r\n"

        with self.assertRaisesRegex(FramingError, "marker"):
            parse_at_read_response(response, command, 0)

    def test_rejects_invalid_suffix(self):
        command = b'AT#M2MREAD="/bad"'
        response = command + b"\r\r\n<<<abc\r\nERROR\r\n"

        with self.assertRaisesRegex(FramingError, "success suffix"):
            parse_at_read_response(response, command, 3)


class BuildReadCommandTests(unittest.TestCase):
    def test_builds_absolute_path_command(self):
        self.assertEqual(
            build_read_command("/boot/appsboot.mbn"),
            b'AT#M2MREAD="/boot/appsboot.mbn"',
        )

    def test_rejects_relative_or_unsafe_paths(self):
        for path in ("boot/appsboot.mbn", '/bad"path', "/bad\npath"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    build_read_command(path)


class AcquireFromPortTests(unittest.TestCase):
    def test_reads_complete_binary_response_across_small_chunks(self):
        command = build_read_command("/binary")
        payload = b"\x00\xff\r\nOK\r\ncontent"
        response = command + b"\r\r\n<<<" + payload + b"\r\nOK\r\n"
        port = FakeSerial(response, chunk_size=2)

        result = acquire_from_port(port, "/binary", len(payload), timeout=0.1)

        self.assertEqual(result, payload)
        self.assertEqual(port.writes, [command + b"\r"])
        self.assertTrue(port.reset_called)
        self.assertTrue(port.flush_called)

    def test_times_out_on_short_response(self):
        command = build_read_command("/short")
        port = FakeSerial(command + b"\r\r\n<<<abc", chunk_size=20)

        with self.assertRaisesRegex(AcquisitionError, "timed out"):
            acquire_from_port(port, "/short", 10, timeout=0.01)


class AtomicWriteTests(unittest.TestCase):
    def test_writes_payload_without_transforming_bytes(self):
        payload = b"\x00\xff\r\nOK\r\n"
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory) / "nested" / "capture.bin"

            write_payload_atomic(destination, payload)

            self.assertEqual(destination.read_bytes(), payload)

    def test_refuses_to_replace_existing_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory) / "capture.bin"
            destination.write_bytes(b"existing")

            with self.assertRaises(FileExistsError):
                write_payload_atomic(destination, b"replacement")

            self.assertEqual(destination.read_bytes(), b"existing")


class ResultTests(unittest.TestCase):
    def test_builds_hash_and_length_manifest(self):
        payload = b"abc"

        result = build_result("/example", 3, payload, elapsed_seconds=1.25)

        self.assertEqual(result["remote_path"], "/example")
        self.assertEqual(result["expected_size"], 3)
        self.assertEqual(result["actual_size"], 3)
        self.assertEqual(
            result["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(result["elapsed_seconds"], 1.25)
        self.assertTrue(result["framing_valid"])


class RestoreWorkingDirectoryTests(unittest.TestCase):
    def test_restores_and_verifies_original_directory(self):
        change = b'AT#M2MCHDIR="/data/azc/mod"\r\r\nOK\r\n'
        query = (
            b'AT#M2MCHDIR?\r\r\n#M2MCHDIR: "/data/azc/mod"\r\n\r\nOK\r\n'
        )
        port = ScriptedSerial([change, query])

        restore_working_directory(port, timeout=0.1)

        self.assertEqual(
            port.writes,
            [b'AT#M2MCHDIR="/data/azc/mod"\r', b"AT#M2MCHDIR?\r"],
        )

    def test_rejects_unverified_restore(self):
        change = b'AT#M2MCHDIR="/data/azc/mod"\r\r\nOK\r\n'
        query = b'AT#M2MCHDIR?\r\r\nERROR\r\n'
        port = ScriptedSerial([change, query])

        with self.assertRaisesRegex(AcquisitionError, "restore"):
            restore_working_directory(port, timeout=0.1)


class RunAcquisitionTests(unittest.TestCase):
    def test_acquires_writes_manifests_and_restores(self):
        remote_path = "/known.bin"
        payload = b"\x00known\xff"
        command = build_read_command(remote_path)
        read_response = command + b"\r\r\n<<<" + payload + b"\r\nOK\r\n"
        change = b'AT#M2MCHDIR="/data/azc/mod"\r\r\nOK\r\n'
        query = (
            b'AT#M2MCHDIR?\r\r\n#M2MCHDIR: "/data/azc/mod"\r\n\r\nOK\r\n'
        )
        port = ScriptedSerial([read_response, change, query])

        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory) / "known.bin"
            result = run_acquisition(
                port, remote_path, len(payload), destination, timeout=0.1
            )

            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(result["actual_size"], len(payload))
            self.assertEqual(result["output"], str(destination))
            self.assertTrue(result["working_directory_restored"])

        self.assertEqual(
            port.writes,
            [
                command + b"\r",
                b'AT#M2MCHDIR="/data/azc/mod"\r',
                b"AT#M2MCHDIR?\r",
            ],
        )


class ParseCliArgsTests(unittest.TestCase):
    def test_parses_required_acquisition_arguments(self):
        args = parse_cli_args(
            [
                "--remote",
                "/boot/appsboot.mbn",
                "--size",
                "584016",
                "--output",
                "/tmp/appsboot.mbn",
            ]
        )

        self.assertEqual(args.port, "/dev/ttyUSB2")
        self.assertEqual(args.remote, "/boot/appsboot.mbn")
        self.assertEqual(args.size, 584016)
        self.assertEqual(args.output, pathlib.Path("/tmp/appsboot.mbn"))
        self.assertEqual(args.timeout, 30.0)


if __name__ == "__main__":
    unittest.main()
