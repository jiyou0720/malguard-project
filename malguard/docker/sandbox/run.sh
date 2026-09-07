#!/bin/bash
# MalGuard Sandbox 실행 스크립트
# 사용법: /sandbox/run.sh /samples/<filename>

SAMPLE_PATH="$1"
REPORT="/sandbox/report.json"
LOG_DIR="/sandbox/logs"
STRACE_LOG="$LOG_DIR/strace.log"
NET_LOG="$LOG_DIR/network.log"

if [ -z "$SAMPLE_PATH" ]; then
    echo "[ERROR] 파일 경로 필요"
    exit 1
fi

EXT="${SAMPLE_PATH##*.}"
echo "[INFO] 분석 시작: $SAMPLE_PATH (확장자: $EXT)"

mkdir -p "$LOG_DIR"

# ── 네트워크 모니터링 (백그라운드) ────────────────────────────
# tcpdump로 DNS + TCP 연결 수집
tcpdump -i any -n -l -q 2>/dev/null \
    | grep -E "A\?|UDP|TCP" \
    | while read line; do
        echo "MALGUARD_NET: $line"
    done &
TCPDUMP_PID=$!

# ── 파일 실행 (strace 부착) ────────────────────────────────────
case "$EXT" in
    exe|dll)
        # Linux에서는 실제 실행 불가 → file 정보만 수집
        echo "[INFO] PE 파일 정적 실행 시뮬레이션"
        strace -f -e trace=openat,read,write,execve,connect,unlink,mkdir \
               -o "$STRACE_LOG" \
               python3 /sandbox/monitor.py "$SAMPLE_PATH" 2>&1
        ;;
    bat|ps1)
        # 스크립트 파일은 내용 분석
        echo "[INFO] 스크립트 분석"
        strace -f -e trace=all \
               -o "$STRACE_LOG" \
               python3 /sandbox/monitor.py "$SAMPLE_PATH" 2>&1
        ;;
    *)
        echo "[INFO] 기타 파일 분석"
        python3 /sandbox/monitor.py "$SAMPLE_PATH" 2>&1
        ;;
esac

SAMPLE_EXIT=$?

# ── tcpdump 종료 ───────────────────────────────────────────────
kill $TCPDUMP_PID 2>/dev/null

# ── strace 로그 파싱 → report.json ────────────────────────────
python3 /sandbox/parse_strace.py "$STRACE_LOG" "$NET_LOG" "$REPORT"

echo "[INFO] 분석 완료 (exit: $SAMPLE_EXIT)"
cat "$REPORT"
