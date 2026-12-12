import os
import socket


HOST = os.getenv("SYSLOG_HOST", "127.0.0.1")
PORT = int(os.getenv("SYSLOG_PORT", "5514"))

TIMEOUT = 5


# 테스트용 가상 보안 로그
SAMPLE_LOGS = [
    (
        "date=2026-12-12 time=10:00:00 "
        "srcip=192.0.2.10 dstip=198.51.100.20 "
        "dstport=443 action=accept"
    ),
    (
        "2026-12-12 10:05:00 "
        "user=user01 src=192.0.2.20 "
        "action=Logon_Deny"
    ),
    (
        "Dec 12 10:10:00 server01 "
        "sshd[1234]: Failed password for user01 "
        "from 192.0.2.30 port 52341 ssh2"
    ),
]


def send_tcp(message):
    """TCP 방식으로 로그를 전송한다."""

    with socket.create_connection(
        (HOST, PORT),
        timeout=TIMEOUT,
    ) as client:

        # TCP 메시지 구분을 위해 줄바꿈 추가
        data = (message + "\n").encode("utf-8")

        client.sendall(data)

    print("[TCP] Sent")


def send_udp(message):
    """UDP 방식으로 로그를 전송한다."""

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM,
    ) as client:

        client.settimeout(TIMEOUT)

        client.sendto(
            message.encode("utf-8"),
            (HOST, PORT),
        )

    print("[UDP] Sent")


def main():
    """TCP 및 UDP 테스트 로그를 전송한다."""

    print("=== Syslog Sender ===")

    try:
        for message in SAMPLE_LOGS:

            send_tcp(message)
            send_udp(message)

    except OSError as error:
        print(f"Transmission failed: {error}")
        raise SystemExit(1)

    print("Transmission completed")


if __name__ == "__main__":
    main()