import json
import socket
import threading
import tempfile
import unittest
import time

from pathlib import Path
from unittest.mock import patch

import collector
import processor


SAMPLE_LOG = (
    "date=2026-12-12 time=10:00:00 "
    "srcip=192.0.2.10 dstip=198.51.100.20 "
    "dstport=443 action=accept"
)


class TestCollector(unittest.TestCase):
    """로그 수집 서버 단위 테스트."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.output_file = (
            Path(self.temp_dir.name) / "syslog.jsonl"
        )

        # 실제 수집 파일 대신 임시 파일 사용
        self.original_save = collector.save_event

        self.patcher = patch(
            "collector.save_event",
            side_effect=lambda event: self.original_save(
                event,
                self.output_file,
            ),
        )

        self.mock_save = self.patcher.start()

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(self.patcher.stop)

    def test_build_event(self):
        event = collector.build_event(
            SAMPLE_LOG,
            "127.0.0.1",
            12345,
            "TCP",
        )

        self.assertEqual(event["protocol"], "TCP")
        self.assertEqual(event["message"], SAMPLE_LOG)
        self.assertIn("received_at", event)

    def test_source_ip(self):
        event = collector.build_event(
            SAMPLE_LOG,
            "192.0.2.10",
            12345,
            "UDP",
        )

        self.assertEqual(
            event["source_ip"],
            "192.0.2.10",
        )

    def test_source_port(self):
        event = collector.build_event(
            SAMPLE_LOG,
            "127.0.0.1",
            12345,
            "TCP",
        )

        self.assertEqual(
            event["source_port"],
            12345,
        )

    def test_protocol_uppercase(self):
        event = collector.build_event(
            SAMPLE_LOG,
            "127.0.0.1",
            12345,
            "udp",
        )

        self.assertEqual(event["protocol"], "UDP")

    def test_save_event(self):
        event = {"message": SAMPLE_LOG}

        self.original_save(event, self.output_file)

        saved = json.loads(
            self.output_file.read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(saved, event)

    def test_append_event(self):
        self.original_save(
            {"message": "log1"},
            self.output_file,
        )

        self.original_save(
            {"message": "log2"},
            self.output_file,
        )

        lines = self.output_file.read_text(
            encoding="utf-8"
        ).splitlines()

        self.assertEqual(len(lines), 2)

    def test_valid_message(self):
        result = collector.process_message(
            SAMPLE_LOG.encode("utf-8"),
            ("127.0.0.1", 12345),
            "TCP",
        )

        self.assertTrue(result)
        self.mock_save.assert_called_once()

    def test_empty_message(self):
        result = collector.process_message(
            b"",
            ("127.0.0.1", 12345),
            "TCP",
        )

        self.assertFalse(result)
        self.mock_save.assert_not_called()

    def test_invalid_encoding(self):
        result = collector.process_message(
            b"\xff\xfe",
            ("127.0.0.1", 12345),
            "UDP",
        )

        self.assertFalse(result)
        self.mock_save.assert_not_called()

    def test_oversized_message(self):
        result = collector.process_message(
            b"A" * (collector.MAX_MESSAGE_SIZE + 1),
            ("127.0.0.1", 12345),
            "UDP",
        )

        self.assertFalse(result)
        self.mock_save.assert_not_called()

    def test_save_failure(self):
        self.mock_save.side_effect = OSError(
            "Write failed"
        )

        result = collector.process_message(
            SAMPLE_LOG.encode("utf-8"),
            ("127.0.0.1", 12345),
            "TCP",
        )

        self.assertFalse(result)

    def test_concurrent_write(self):
        threads = []

        for number in range(20):
            thread = threading.Thread(
                target=self.original_save,
                args=(
                    {"message": str(number)},
                    self.output_file,
                ),
            )

            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join()

        lines = self.output_file.read_text(
            encoding="utf-8"
        ).splitlines()

        self.assertEqual(len(lines), 20)

        messages = {
            json.loads(line)["message"]
            for line in lines
        }

        self.assertEqual(
            messages,
            {str(number) for number in range(20)},
        )


class TestProcessor(unittest.TestCase):
    """수집 로그 정규화 테스트."""

    def setUp(self):
        self.event = {
            "received_at": "2026-12-12T10:00:00+00:00",
            "source_ip": "127.0.0.1",
            "source_port": 12345,
            "protocol": "TCP",
            "message": SAMPLE_LOG,
        }

    def test_normalize_event(self):
        result = processor.normalize_event(
            self.event
        )

        self.assertIsNotNone(result)
        self.assertEqual(
            result["log_type"],
            "FIREWALL",
        )
        self.assertEqual(result["action"], "allow")

    def test_preserve_metadata(self):
        result = processor.normalize_event(
            self.event
        )

        self.assertEqual(result["protocol"], "TCP")

        self.assertEqual(
            result["source_ip"],
            "127.0.0.1",
        )

        self.assertEqual(
            result["src_ip"],
            "192.0.2.10",
        )

    def test_missing_message(self):
        self.assertIsNone(
            processor.normalize_event({})
        )

    def test_invalid_message_type(self):
        self.assertIsNone(
            processor.normalize_event(
                {"message": 12345}
            )
        )

    def test_unsupported_log(self):
        self.assertIsNone(
            processor.normalize_event(
                {"message": "invalid log"}
            )
        )

    def test_output_schema(self):
        result = processor.normalize_event(
            self.event
        )

        self.assertEqual(
            set(result.keys()),
            set(processor.OUTPUT_FIELDS),
        )

        self.assertEqual(len(result), 16)

    def test_process_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.jsonl"

            path.write_text(
                json.dumps(self.event) + "\n",
                encoding="utf-8",
            )

            results, total, failed = (
                processor.process_file(path)
            )

            self.assertEqual(total, 1)
            self.assertEqual(len(results), 1)
            self.assertEqual(failed, 0)

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.jsonl"

            path.write_text(
                json.dumps(self.event)
                + "\ninvalid json\n",
                encoding="utf-8",
            )

            results, total, failed = (
                processor.process_file(path)
            )

            self.assertEqual(total, 2)
            self.assertEqual(len(results), 1)
            self.assertEqual(failed, 1)


class TestNetwork(unittest.TestCase):
    """실제 TCP/UDP 소켓 통신 테스트."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.output_file = (
            Path(self.temp_dir.name) / "network.jsonl"
        )

        original_save = collector.save_event

        self.patcher = patch(
            "collector.save_event",
            side_effect=lambda event: original_save(
                event,
                self.output_file,
            ),
        )

        self.patcher.start()

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(self.patcher.stop)

    def start_server(self, server_class, handler):
        # 포트 충돌 방지를 위해 OS가 빈 포트를 할당
        server = server_class(
            ("127.0.0.1", 0),
            handler,
        )

        thread = threading.Thread(
            target=server.serve_forever,
            daemon=True,
        )

        thread.start()

        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(cleanup)

        return server.server_address

    def wait_for_events(self, count=1):
        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:

            if self.output_file.exists():
                lines = self.output_file.read_text(
                    encoding="utf-8"
                ).splitlines()

                if len(lines) >= count:
                    try:
                        return [
                            json.loads(line)
                            for line in lines
                        ]
                    except json.JSONDecodeError:
                        pass

            time.sleep(0.05)

        self.fail("Expected events were not received")

    def test_tcp_receive(self):
        address = self.start_server(
            collector.TCPServer,
            collector.TCPHandler,
        )

        with socket.create_connection(
            address,
            timeout=5,
        ) as client:

            client.sendall(
                (SAMPLE_LOG + "\n").encode("utf-8")
            )

        events = self.wait_for_events()

        self.assertEqual(events[0]["protocol"], "TCP")
        self.assertEqual(events[0]["message"], SAMPLE_LOG)

    def test_udp_receive(self):
        address = self.start_server(
            collector.UDPServer,
            collector.UDPHandler,
        )

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM,
        ) as client:

            client.sendto(
                SAMPLE_LOG.encode("utf-8"),
                address,
            )

        events = self.wait_for_events()

        self.assertEqual(events[0]["protocol"], "UDP")
        self.assertEqual(events[0]["message"], SAMPLE_LOG)

    def test_tcp_multiple_messages(self):
        address = self.start_server(
            collector.TCPServer,
            collector.TCPHandler,
        )

        with socket.create_connection(
            address,
            timeout=5,
        ) as client:

            client.sendall(b"log1\nlog2\n")

        events = self.wait_for_events(count=2)

        self.assertEqual(events[0]["message"], "log1")
        self.assertEqual(events[1]["message"], "log2")


if __name__ == "__main__":
    unittest.main()