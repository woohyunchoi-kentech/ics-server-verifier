#!/bin/bash
# ICS Server Verifier - systemd 서비스 설치 스크립트

set -e

SERVICE_NAME="ics-verifier"
SERVICE_FILE="ics-verifier.service"
INSTALL_DIR="/home/woohyunchoi/ics-server-verifier"

echo "=== ICS Server Verifier 서비스 설치 ==="

# 현재 디렉토리 확인
if [ ! -f "$INSTALL_DIR/$SERVICE_FILE" ]; then
    echo "ERROR: $SERVICE_FILE 파일을 찾을 수 없습니다."
    echo "       현재 경로: $(pwd)"
    exit 1
fi

# 로그 및 데이터 디렉토리 생성
echo "1. 디렉토리 생성..."
mkdir -p "$INSTALL_DIR/logs"
mkdir -p "$INSTALL_DIR/data"

# 서비스 파일 복사 (sudo 필요)
echo "2. systemd 서비스 파일 설치..."
sudo cp "$INSTALL_DIR/$SERVICE_FILE" /etc/systemd/system/

# systemd 데몬 리로드
echo "3. systemd 데몬 리로드..."
sudo systemctl daemon-reload

# 서비스 활성화
echo "4. 서비스 활성화 (부팅 시 자동 시작)..."
sudo systemctl enable $SERVICE_NAME

echo ""
echo "=== 설치 완료 ==="
echo ""
echo "사용 방법:"
echo "  시작:     sudo systemctl start $SERVICE_NAME"
echo "  중지:     sudo systemctl stop $SERVICE_NAME"
echo "  재시작:   sudo systemctl restart $SERVICE_NAME"
echo "  상태확인: sudo systemctl status $SERVICE_NAME"
echo "  로그확인: sudo journalctl -u $SERVICE_NAME -f"
echo ""
echo "서비스를 시작하려면:"
echo "  sudo systemctl start $SERVICE_NAME"
