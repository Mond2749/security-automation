import os
import json
import logging
import socketserver
import threading

from pathlib import Path
from datetime import datetime, timezone


# 기본 환경 설정
BASE_DIR = Path(__file__).resolve().parent

HOST = os.getenv("SYSLOG_HOST", "127.0.0.1")
PORT = int(os.getenv("SYSLOG_PORT", "5514"))

OUTPUT_DIR = Path(
    os.getenv("SYSLOG_OUTPUT_DIR", str(BASE_DIR / "data"))
)

OUTPUT_FILE = OUTPUT_DIR / "syslog.jsonl"

# 최대 메시지 크기: 8KB
MAX_MESSAGE_SIZE = 8192

# TCP 연결 타임아웃
TCP_TIMEOUT = 30

# 동시 파일 쓰기 충돌 방지
WRITE_LOCK = threading.Lock()


# 프로그램 실행 로그 설정
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


def build_event(message, source_ip, source_port, protocol):
    """수신한 로그를 공통 수집 이벤트로 변환한다."""

    return {
        "received_at": datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),

        "source_ip": source_ip,
        "source_port": source_port,
        "protocol": protocol.upper(),
        "message": message,
    }


def save_event(event, output_file=OUTPUT_FILE):
    """수집 이벤트를 JSONL 파일에 추가 저장한다."""

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    # 하나의 이벤트를 한 줄의 JSON으로 변환
    line = json.dumps(
        event,
        ensure_ascii=False,
    )

    # 여러 스레드가 동시에 파일을 수정하지 않도록 보호
    with WRITE_LOCK:

        with output_file.open(
            mode="a",
            encoding="utf-8",
        ) as file:

            file.write(line + "\n")


def process_message(data, client_address, protocol):
    """수신 데이터 검증 및 저장을 수행한다."""

    if len(data) > MAX_MESSAGE_SIZE:
        logger.warning("Message size exceeded")
        return False

    try:
        message = data.decode("utf-8").strip()

    except UnicodeDecodeError:
        logger.warning("Invalid message encoding")
        return False

    if not message:
        return False

    source_ip, source_port = client_address[:2]

    event = build_event(
        message,
        source_ip,
        source_port,
        protocol,
    )

    try:
        save_event(event)

    except OSError:
        logger.error("Failed to save event")
        return False

    logger.info(
        "Received | %s | %s:%s",
        protocol.upper(),
        source_ip,
        source_port,
    )

    return True


class TCPHandler(socketserver.StreamRequestHandler):
    """TCP 기반 로그 수신 처리 클래스."""

    def handle(self):

        self.request.settimeout(TCP_TIMEOUT)

        try:
            while True:

                # TCP 메시지는 줄바꿈 기준으로 구분
                data = self.rfile.readline(
                    MAX_MESSAGE_SIZE + 2
                )

                if not data:
                    break

                # 불완전하거나 크기를 초과한 메시지는 연결 종료
                if not data.endswith(b"\n"):
                    logger.warning(
                        "Invalid TCP message framing"
                    )
                    break

                payload = data.rstrip(b"\r\n")

                if len(payload) > MAX_MESSAGE_SIZE:
                    logger.warning(
                        "TCP message size exceeded"
                    )
                    break

                process_message(
                    payload,
                    self.client_address,
                    "TCP",
                )

        except TimeoutError:
            logger.warning("TCP connection timeout")

        except OSError:
            logger.warning("TCP connection error")


class UDPHandler(socketserver.BaseRequestHandler):
    """UDP 기반 로그 수신 처리 클래스."""

    def handle(self):

        data = self.request[0]

        process_message(
            data,
            self.client_address,
            "UDP",
        )


class TCPServer(socketserver.ThreadingTCPServer):
    """멀티스레드 TCP 수집 서버."""

    allow_reuse_address = True
    daemon_threads = True


class UDPServer(socketserver.ThreadingUDPServer):
    """멀티스레드 UDP 수집 서버."""

    allow_reuse_address = True
    daemon_threads = True

    # 일반적인 UDP 데이터그램을 충분히 수신한 뒤
    # process_message에서 메시지 크기를 검증한다.
    max_packet_size = 65535


def main():
    """TCP 및 UDP 수집 서버를 실행한다."""

    try:
        with TCPServer(
            (HOST, PORT),
            TCPHandler,
        ) as tcp_server:

            with UDPServer(
                (HOST, PORT),
                UDPHandler,
            ) as udp_server:

                tcp_thread = threading.Thread(
                    target=tcp_server.serve_forever,
                    daemon=True,
                )

                udp_thread = threading.Thread(
                    target=udp_server.serve_forever,
                    daemon=True,
                )

                tcp_thread.start()
                udp_thread.start()

                logger.info(
                    "TCP collector started: %s:%s",
                    HOST,
                    PORT,
                )

                logger.info(
                    "UDP collector started: %s:%s",
                    HOST,
                    PORT,
                )

                logger.info(
                    "Output file: %s",
                    OUTPUT_FILE,
                )

                try:
                    # 메인 스레드 유지
                    while (
                        tcp_thread.is_alive()
                        and udp_thread.is_alive()
                    ):
                        tcp_thread.join(timeout=1)

                except KeyboardInterrupt:
                    logger.info("Stopping collector")

                finally:
                    tcp_server.shutdown()
                    udp_server.shutdown()

                    tcp_thread.join()
                    udp_thread.join()

    except OSError:
        logger.exception("Failed to start collector")
        raise SystemExit(1)

    logger.info("Collector stopped")


if __name__ == "__main__":
    main()