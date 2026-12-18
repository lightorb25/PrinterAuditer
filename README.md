<div align="center">

<img src="app/icon.svg" width="72" height="72" alt="PrinterAuditer">

# PrinterAuditer

**사내 프린터의 관리자 기본 계정·인증 설정을 한 번에 점검하는 웹 앱**

[![release](https://img.shields.io/badge/release-v0.1-7c3aed)](#변경-이력)
[![python](https://img.shields.io/badge/Python-3.12-3776ab?logo=python&logoColor=white)](requirements.txt)
[![fastapi](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)](requirements.txt)
[![playwright](https://img.shields.io/badge/Playwright-1.55-2ead33?logo=playwright&logoColor=white)](requirements.txt)
[![docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker&logoColor=white)](compose.yaml)
[![sso](https://img.shields.io/badge/SSO-Keycloak-4d4d4d?logo=keycloak&logoColor=white)](#keycloak-sso)
[![air-gapped](https://img.shields.io/badge/air--gapped-ready-2ea44f)](#에어갭-배포)

[빠른 시작](#빠른-시작) · [동작 원리](#동작-원리) · [스크린샷](#스크린샷) · [설치](#설치) · [설정](#설정) · [사용 가이드](#사용-가이드) · [판정 규칙](#제조사별-판정-규칙) · [보안](#보안-및-운영-주의)

</div>

---

PrinterAuditer는 프린터 IP와 제조사를 등록해 두고, 버튼 한 번으로 **관리자 페이지가 기본 계정이나 빈 비밀번호로 열리는지** 점검하는 관리자용 웹 앱입니다. 결과는 프린터별 `양호` · `불량` · `확인 필요`로 정리되고, 조치 후 재점검하면 **조치 확인** 여부를 바로 보여 줍니다.

- 지원 제조사: **Canon, Fuji Xerox, Samsung, HP, Epson, OKI**
- 프린터 등록: 직접 입력 또는 CSV 업로드(Excel에서 저장한 파일 그대로)
- 점검 현황: 프린터별 최신 판정, 필터, 선택 재점검, CSV/Excel 내보내기
- 수동 판정과 변경 기록, 실시간 점검 로그
- Keycloak SSO 또는 로컬 관리자 로그인, 외부 CDN 없이 동작(에어갭 환경 지원)

> [!IMPORTANT]
> 관리 권한이 있는 장비에만 사용하세요. 점검은 등록한 IP로 실제 로그인 요청을 보냅니다.

## 빠른 시작

Linux Docker 호스트에서 실행합니다(호스트 네트워크 사용).

```sh
git clone https://github.com/lightorb25/PrinterAuditer.git
cd PrinterAuditer
cp .env.example .env
```

Keycloak 없이 먼저 써 보려면 `.env`를 다음처럼 바꿉니다.

```dotenv
OIDC_ONLY=0
OIDC_ISSUER=
OIDC_CLIENT_ID=
OIDC_REDIRECT_URI=
ADMIN_USERNAME=admin
ADMIN_PASSWORD=12자-이상의-고유한-비밀번호
```

```sh
docker compose up -d --build
```

브라우저에서 `http://your-server:9800`에 접속해 로그인한 뒤 **프린터 등록**에서 장비를 넣고, 대시보드의 **새 점검 시작**을 누르면 됩니다.

## 동작 원리

```mermaid
flowchart LR
    U([관리자 브라우저]) -->|프린터 등록 / 점검 시작| A[웹 앱<br/>FastAPI :9800]
    A -->|작업 대기열| DB[(SQLite<br/>printer_audit.db)]
    DB --> W[백그라운드 워커<br/>앱 내부 단일 스레드]
    W -->|HTTP/HTTPS 요청| P1[Canon · Fuji · Epson · OKI]
    W -->|헤드리스 Chromium| P2[Samsung · HP]
    W -->|판정 · 근거 · 로그| DB
    DB --> A
    A -->|점검 현황 · 조치 확인 · CSV/Excel| U
```

1. 점검을 시작하면 등록된 프린터(또는 선택한 프린터)로 작업이 만들어지고, 앱 프로세스 안의 **단일 백그라운드 워커**가 한 대씩 점검합니다.
2. 제조사마다 정해진 관리자 페이지에 접속해 **브라우저 로그인(HTTP 401)이 뜨는지**, **기본 계정·빈 비밀번호로 로그인되는지**를 확인합니다. 화면 조작이 필요한 Samsung과 HP는 헤드리스 Chromium(Playwright)으로 확인합니다.
3. 각 결과는 `양호` · `취약 의심` · `확인 필요` · `접속 오류`와 근거 문장으로 저장되고, 점검 현황에서는 `양호` / `불량` / `확인 필요` / `미점검`으로 묶어 보여 줍니다.
4. 재점검하면 이전 판정과 비교해 `조치 확인`, `여전히 문제`, `새 문제`를 표시합니다.
5. 점검에 사용한 자격 증명은 저장하지 않습니다. 프린터는 IP로 접속하므로 HTTPS 인증서 검증을 하지 않고 구형 TLS도 허용합니다.

## 스크린샷

> 아래 화면은 테스트용 루프백 주소(127.0.0.x)에 띄운 가상 프린터로 찍은 것입니다.

| 대시보드 | 점검 현황 |
| --- | --- |
| <img src="docs/images/dashboard.png" alt="대시보드"> | <img src="docs/images/status.png" alt="점검 현황"> |
| **프린터 등록 (CSV 업로드)** | **점검 상세와 실시간 로그** |
| <img src="docs/images/register.png" alt="프린터 등록"> | <img src="docs/images/job-detail.png" alt="점검 상세"> |
| **재점검과 조치 확인** | **프린터 정보 · 수동 판정** |
| <img src="docs/images/recheck.png" alt="조치 확인"> | <img src="docs/images/edit.png" alt="수동 판정"> |

## 설치

### 요구 사항

- Linux Docker 호스트, Docker Engine과 Compose v2 (`network_mode: host` 사용)
- 호스트의 `PORT`(기본 9800)가 비어 있을 것
- 프린터 관리 페이지(HTTP/HTTPS)로 접속되는 네트워크

### Docker Compose로 실행

```sh
cp .env.example .env        # 값 수정 (아래 '설정' 참고)
docker compose up -d --build
```

`.env`를 바꾼 뒤에는 컨테이너만 다시 만듭니다.

```sh
docker compose up -d --no-build --force-recreate
```

DB는 `printer-data` 볼륨에 보존됩니다. 이미지에 Playwright Chromium Headless Shell이 들어 있어 Samsung·HP 점검도 컨테이너 안에서 실행됩니다. 작업 대기열이 중복 처리되지 않도록 **서버 프로세스는 한 개**로 실행하세요(기본 설정 그대로면 됩니다).

### 에어갭 배포

화면의 CSS, 아이콘, 차트, 실시간 로그 스크립트는 앱이 직접 제공하며 외부 CDN, 웹폰트, 외부 JS 요청이 없습니다. CSP도 외부 리소스 로드를 막습니다.

```sh
# 인터넷이 되는 빌드 머신
docker compose build
docker save printer-audit:latest | gzip > printer-audit-image.tar.gz

# 에어갭 서버 (저장소 파일과 이미지 압축 파일을 복사한 뒤)
docker load < printer-audit-image.tar.gz
cp .env.example .env        # 값 수정
docker compose up -d --no-build
```

에어갭 서버에서는 `--build`를 쓰지 마세요. Python 패키지와 Chromium을 내려받아야 합니다.

### Docker 없이 실행 (개발용)

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium
export OIDC_ONLY=0 ADMIN_USERNAME=admin ADMIN_PASSWORD='12자 이상의 고유한 비밀번호'
uvicorn app.main:app --host 0.0.0.0 --port 9800
```

## 설정

### 환경 변수 (`.env`)

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `PORT` | `9800` | 웹이 대기할 호스트 포트 |
| `OIDC_ONLY` | `1` | `1`이면 Keycloak 로그인만, `0`이면 로컬 로그인 사용(OIDC 값을 채우면 둘 다 표시) |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 없음 | 로컬 관리자. 처음 시작할 때 한 번 DB에 만들어짐(12자 이상) |
| `OIDC_ISSUER` | 없음 | 예: `http://your-server:8080/realms/security` |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | 없음 | Keycloak 클라이언트. Public 클라이언트면 Secret 비움 |
| `OIDC_REDIRECT_URI` | 없음 | `http://your-server:9800/auth/callback` |
| `OIDC_LOGOUT_REDIRECT_URI` | 없음 | 로그아웃 후 돌아올 주소(선택) |
| `OIDC_ADMIN_ROLE` | 없음 | 비우면 Realm의 인증된 사용자 모두 허용 |
| `COOKIE_SECURE` | `0` | HTTPS로 제공할 때 `1` |

### Keycloak 없이 사용하기

- `OIDC_ONLY`는 **반드시 `0`으로 적어야** 합니다. 비우거나 줄을 지우면 Compose 기본값 `1`이 적용됩니다.
- 로컬 관리자 계정은 **처음 시작할 때 한 번** `ADMIN_USERNAME`/`ADMIN_PASSWORD`로 만들어집니다. 값이 없거나 12자 미만이면 앱이 시작되지 않습니다.
- 이후 `.env` 비밀번호를 바꿔도 기존 계정은 바뀌지 않습니다. 바꾸려면 DB의 `admins` 테이블에서 해당 행을 지운 뒤 다시 시작하세요.

### Keycloak SSO

[ScanScope](https://github.com/lightorb25/ScanScope)와 같은 `security` Realm의 브라우저 세션을 공유합니다. 한 앱에서 로그인하면 다른 앱은 비밀번호 없이 들어갑니다. 아래 `your-server`는 서버의 IP나 호스트 이름으로 바꾸세요.

Keycloak `security` Realm에 OpenID Connect 클라이언트를 만듭니다.

| 항목 | 값 |
| --- | --- |
| Client ID | `printer-audit` |
| Standard flow | On |
| Valid redirect URIs | `http://your-server:9800/auth/callback` |
| Valid post logout redirect URIs | `http://your-server:9800/signed-out` |

```dotenv
OIDC_ONLY=1
OIDC_ISSUER=http://your-server:8080/realms/security
OIDC_CLIENT_ID=printer-audit
OIDC_CLIENT_SECRET=
OIDC_REDIRECT_URI=http://your-server:9800/auth/callback
OIDC_LOGOUT_REDIRECT_URI=http://your-server:9800/signed-out
OIDC_ADMIN_ROLE=
```

- 역할로 제한하려면 `OIDC_ADMIN_ROLE`에 값을 넣고, ID 토큰의 `realm_access.roles` 또는 `resource_access.<client-id>.roles`에 그 역할이 들어가게 설정하세요.
- 앱과 사용자 브라우저 모두 Keycloak 주소에 접속할 수 있어야 합니다.
- SSO 세션은 8시간 유지되며, 로그아웃 시 `id_token_hint`로 Keycloak 중앙 세션 종료를 요청합니다.

## 사용 가이드

### 1. 프린터 등록

**프린터 등록** 메뉴에서 두 가지 방법으로 등록합니다.

- **직접 입력**: 제조사와 그룹/위치를 고르고 IP를 줄바꿈이나 쉼표로 여러 개 입력(한 번에 최대 5,000대).
- **CSV 업로드**: **양식 내려받기**로 받은 파일에 `IP, 제조사, 그룹/위치, 비고` 순서로 채워 올립니다.
  - Excel에서 저장한 CSV(UTF-8, EUC-KR)와 탭 구분 파일도 읽습니다.
  - 제조사는 영문·한글(캐논, 후지, 삼성, 엡손, 오키 등) 모두 됩니다.
  - 이미 등록된 IP는 새 값으로 바뀌고(빈 칸은 기존 값 유지) 변경 기록에 남습니다. 잘못된 행은 건너뛰고 행 번호와 이유를 보여 줍니다.

### 2. 점검 실행

대시보드의 **새 점검 시작**을 누르면 등록된 모든 프린터를 점검합니다. 작업 상세 화면에서 진행률과 로그가 2초마다 갱신됩니다. 진행 중인 점검은 **점검 취소**로 멈출 수 있습니다(현재 장비 점검이 끝나면 중지).

### 3. 점검 현황과 조치

**점검 현황**은 프린터마다 가장 최근 결과를 보여 줍니다.

| 현황 판정 | 포함되는 점검 결과 |
| --- | --- |
| `양호` | 양호 |
| `불량` | 취약 의심 |
| `확인 필요` | 확인 필요, 접속 오류 |
| `미점검` | 아직 점검하지 않음 |

- 상단 카드나 필터로 판정·제조사·그룹/위치·검색어별로 봅니다. 마지막 필터/검색 조건은 기억되어, 수동 판정·정보 수정 후 **점검 현황**으로 돌아와도 그대로 유지됩니다. **초기화**를 누르면 해제됩니다.
- 체크박스로 고른 뒤 **선택한 프린터 재점검**(또는 **불량·확인 필요 선택**으로 문제 장비만 한 번에 선택).
- 현재 필터 그대로 **CSV**(UTF-8 BOM, Excel에서 바로 열림) 또는 **Excel**(.xlsx)로 내보냅니다.

### 4. 재점검과 조치 확인

끝난 작업 화면에서 **전체 재점검** 또는 **문제 장비 재점검**(양호가 아닌 장비만)을 누르면 새 작업이 만들어지고, 결과에 이전 판정 대비 `조치 확인` · `여전히 문제` · `새 문제`가 표시됩니다.

### 5. 프린터 정보 수정과 수동 판정

점검 현황에서 IP를 누르면 프린터 정보(IP, 제조사, 그룹/위치, 비고)를 고치거나, 현장 확인 결과에 따라 판정을 `양호` / `불량` / `확인 필요`로 직접 지정할 수 있습니다. 변경자·시각·내용은 변경 기록에 남고, 수동 판정은 그 프린터를 다시 점검하면 새 결과로 대체됩니다. 프린터 삭제도 이 화면에서 합니다.

### 6. 작업 상태

- 서버가 종료되거나 재시작되면 진행 중이던 작업은 `중단됨`으로 남고 자동으로 다시 실행되지 않습니다. 화면의 재점검 버튼으로 다시 실행하세요.
- 점검 중 오류가 나면 `실패`와 오류 내용이 남습니다. 화면의 시각은 한국 표준시(KST)입니다.

## 제조사별 판정 규칙

| 제조사 | 확인 방법 | 양호 | 취약 의심 |
| --- | --- | --- | --- |
| **Canon** | ① 첫 화면 제목 확인 ② `logon.cgi` 빈 비밀번호 로그인 | 제목에 `리모트 UI`(로그인 화면), 빈 비밀번호 거부, `logon.cgi` 없음(404) | 빈 비밀번호 로그인 후 이동 |
| **Fuji Xerox** | `https://IP/prop.htm`에 `11111` / `x-admin` | 401/403 거부 | 200 접근 성공 |
| **Samsung** | 헤드리스 브라우저로 `admin` / `admin@123` 로그인 | 로그인 실패 메시지 | 관리자 메뉴 표시 |
| **HP** (HTTPS) | ① 첫 화면 접속 ② 절전모드면 WakeUp 후 최대 5분 대기, `/hp/device/security/adminPassword` | ①에서 브라우저 로그인(401), 또는 ②에서 401 | ②가 로그인 없이 열림 |
| **Epson** | ① `/PRESENTATION/ADVANCED/COMMON/TOP` ② 네트워크 설정 페이지 | ①이 200, 또는 ②에서 401 | ②가 로그인 없이 열림 |
| **OKI** | `/setupfrm.htm`에 `admin` / `654321`, `999999`, `123456`, `666666` | 모든 비밀번호 거부 | 로그인 성공 또는 로그인 없이 열림 |

- 위 규칙에서 401도 200도 아닌 응답(404, 로그인 폼으로 이동 등)은 `확인 필요`, 접속 실패는 `접속 오류`로 남습니다.
- HP 첫 화면을 브라우저가 열지 못하면(Chromium은 TLS 1.0 미지원) 절전 해제 단계를 건너뛰고 바로 판정합니다.

## 보안 및 운영 주의

- 점검은 실제 로그인 요청을 보냅니다. 관리 권한이 있는 장비만 등록하세요.
- 현재 HTTP로 제공하면 로그인 정보와 세션 쿠키가 암호화되지 않습니다. 운영에서는 HTTPS 역방향 프록시를 두고 `COOKIE_SECURE=1`을 설정하세요.
- `.env`는 Git에 올리지 마세요.

## 변경 이력

- **v0.1** — 첫 릴리스. 6개 제조사 점검, CSV 등록, 점검 현황·수동 판정, 재점검 조치 확인, CSV/Excel 내보내기, Keycloak SSO.
