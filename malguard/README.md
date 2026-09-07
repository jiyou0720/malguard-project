# MalGuard Sandbox

악성코드 분석 및 행위 기반 위험도 평가 플랫폼

---

## 기술 스택

| 파트 | 기술 |
|------|------|
| Backend | Java 21, Spring Boot 3.3, Spring Security, JPA |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS |
| 분석 서버 | Python 3.12, Flask |
| DB | PostgreSQL 16 |
| 인프라 | Docker, Docker Compose |

---

## 프로젝트 구조

```
malguard/
├── docker-compose.yml
├── backend/                   # Spring Boot
│   ├── build.gradle
│   ├── Dockerfile
│   └── src/main/java/com/malguard/
│       ├── MalGuardApplication.java
│       ├── config/            # Security, WebClient 설정
│       ├── controller/        # Auth, Sample, Callback API
│       ├── dto/auth/          # 요청/응답 DTO
│       ├── entity/            # User, Sample, Analysis, BehaviorLog, NetworkLog
│       ├── repository/        # JPA Repository
│       ├── security/          # JWT 유틸, 필터
│       └── service/           # AuthService, SampleService, AnalysisService
│
├── analysis-server/           # Python Flask
│   ├── app.py                 # 메인 서버 (분석 요청 수신 & 콜백)
│   ├── requirements.txt
│   ├── Dockerfile
│   └── analyzers/
│       ├── static_analyzer.py # PE 분석, 문자열 추출
│       ├── risk_scorer.py     # 위험도 점수 산출
│       └── mitre_mapper.py    # MITRE ATT&CK 매핑
│
├── frontend/                  # React + TypeScript
│   ├── src/
│   │   ├── api/               # Axios 클라이언트, API 함수
│   │   ├── pages/             # Login, Register, Dashboard, Upload, Result, History
│   │   ├── components/        # Layout (사이드바)
│   │   └── types/             # TypeScript 타입 정의
│   └── Dockerfile
│
└── uploads/                   # 업로드 파일 공유 볼륨 (자동 생성)
```

---

## 빠른 시작

### 사전 요구사항

- Docker Desktop 설치
- Docker Compose v2 이상

### 실행

```bash
# 1. 저장소 클론
git clone <your-repo-url>
cd malguard

# 2. uploads 디렉토리 생성
mkdir -p uploads

# 3. 전체 서비스 빌드 & 실행
docker-compose up --build

# 4. 브라우저 접속
# 프론트엔드: http://localhost:3000
# 백엔드 API: http://localhost:8080
# 분석 서버:  http://localhost:5000
```

### 로컬 개발 (Docker 없이)

```bash
# PostgreSQL만 Docker로 실행
docker-compose up postgres -d

# Spring Boot
cd backend
./gradlew bootRun

# Python 분석 서버
cd analysis-server
pip install -r requirements.txt
python app.py

# React 프론트엔드
cd frontend
npm install
npm run dev
```

---

## API 엔드포인트

### 인증
| Method | URL | 설명 |
|--------|-----|------|
| POST | `/api/auth/register` | 회원가입 |
| POST | `/api/auth/login` | 로그인 (JWT 반환) |

### 파일 분석
| Method | URL | 설명 |
|--------|-----|------|
| POST | `/api/samples/upload` | 파일 업로드 + 분석 시작 |
| GET | `/api/samples/{sampleId}/analysis` | 분석 결과 조회 |
| GET | `/api/samples/history` | 내 분석 이력 |

### 내부 (Python → Spring)
| Method | URL | 설명 |
|--------|-----|------|
| POST | `/internal/analysis/callback?analysisId={id}` | 분석 결과 수신 |

---

## 분석 흐름

```
사용자 파일 업로드
    ↓
Spring Boot: 파일 저장 + 해시 생성 (MD5/SHA1/SHA256)
    ↓
Spring Boot → Python 서버: 비동기 분석 요청
    ↓
Python: 정적 분석 (PE Header, Import, 문자열, 패킹)
    ↓
Python: 위험도 점수 산출 (0~100)
    ↓
Python: MITRE ATT&CK 매핑
    ↓
Python → Spring Boot: 결과 콜백 전송
    ↓
사용자: 결과 대시보드 확인
```

---

## 다음 개발 단계

### 5~6주차: Docker Sandbox (동적 분석)
- `analysis-server/analyzers/dynamic_analyzer.py` 작성
- Docker-in-Docker로 격리 환경에서 파일 실행
- 프로세스/파일/레지스트리 행위 모니터링

### 13주차: PDF 보고서
- Spring Boot에서 iTextPDF로 분석 결과 → PDF 변환
- `/api/samples/{sampleId}/report` 엔드포인트 추가

### 14주차: AI 요약
- OpenAI API 또는 로컬 LLM 연동
- 행위 로그 기반 자연어 요약 생성

---

## 환경변수

`docker-compose.yml`에서 관리. 프로덕션 배포 시 아래 값 반드시 변경:

| 변수 | 기본값 | 설명 |
|------|--------|------|
| `JWT_SECRET` | `malguard-super-secret-...` | JWT 서명 키 (32자 이상 랜덤 값으로 교체) |
| `POSTGRES_PASSWORD` | `malguard1234` | DB 비밀번호 |
