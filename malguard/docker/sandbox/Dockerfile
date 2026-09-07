# MalGuard Sandbox - 악성코드 격리 실행 환경
# strace 기반 행위 모니터링 + Wine (Windows PE 실행용)
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    strace \
    tcpdump \
    iproute2 \
    python3 \
    python3-pip \
    jq \
    curl \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Wine 설치 (Windows PE 실행 - 선택적)
# RUN dpkg --add-architecture i386 && apt-get update && apt-get install -y wine wine32

RUN mkdir -p /sandbox /samples /sandbox/logs

# 행위 모니터링 스크립트 복사
COPY run.sh         /sandbox/run.sh
COPY monitor.py     /sandbox/monitor.py

RUN chmod +x /sandbox/run.sh

# 실행 결과 JSON 초기화
RUN echo '{"behavior":[],"network":[]}' > /sandbox/report.json

WORKDIR /sandbox
