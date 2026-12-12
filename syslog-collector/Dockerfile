# Python 경량 이미지 사용
FROM python:3.13-slim

# Python 실행 환경 설정
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# 컨테이너 내부 작업 경로
WORKDIR /app

# 일반 사용자 생성
RUN groupadd --gid 10001 collector \
    && useradd --uid 10001 --gid 10001 collector \
    && mkdir -p /app/data \
    && chown -R collector:collector /app

# 수집 서버 코드 복사
COPY --chown=collector:collector collector.py /app/collector.py

# 수집 서버 환경변수
ENV SYSLOG_HOST=0.0.0.0
ENV SYSLOG_PORT=5514
ENV SYSLOG_OUTPUT_DIR=/app/data

# TCP 및 UDP 포트 명시
EXPOSE 5514/tcp
EXPOSE 5514/udp

# Root 권한 사용 방지
USER collector

# 수집 서버 실행
CMD ["python", "collector.py"]