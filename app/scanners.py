"""Printer default-credential / admin-page protection checks (Canon, Fuji Xerox, Samsung, HP, Epson, OKI)."""
import html
import re
import ssl
import requests
import urllib3
from requests.auth import HTTPDigestAuth
from playwright.sync_api import sync_playwright, TimeoutError as BrowserTimeout, Error as PlaywrightError

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class LegacyTLSAdapter(requests.adapters.HTTPAdapter):
    """프린터는 IP 주소에 자체 서명·만료 인증서, 구형 TLS/암호를 쓰는 경우가 많다.
    인증서 검증을 하지 않고, 오래된 TLS 1.0/1.1·약한 암호·구형 재협상도 허용한다."""
    def _context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, AttributeError):
            pass
        try:
            ctx.set_ciphers('ALL:@SECLEVEL=0')
        except ssl.SSLError:
            pass
        ctx.options |= getattr(ssl, 'OP_LEGACY_SERVER_CONNECT', 0x4)
        return ctx

    def init_poolmanager(self, *args, **kwargs):
        kwargs['ssl_context'] = self._context()
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs['ssl_context'] = self._context()
        return super().proxy_manager_for(*args, **kwargs)


def session():
    # 점검마다 새 세션을 써서 이전 점검의 쿠키가 결과에 섞이지 않게 한다.
    s = requests.Session()
    s.verify = False
    s.mount('https://', LegacyTLSAdapter())
    return s


TIMEOUT = 7


def page_title(text):
    m = re.search(r'<title[^>]*>(.*?)</title>', text, re.I | re.S)
    return html.unescape(re.sub(r'\s+', ' ', m.group(1))).strip() if m else ''


def decoded(response):
    # 프린터 웹 UI는 UTF-8/EUC-KR이 섞여 있어 charset 헤더가 없으면 내용으로 추정한다.
    if 'charset' not in response.headers.get('content-type', '').lower():
        response.encoding = response.apparent_encoding
    return response.text


def canon_remote_ui_title(ip):
    """첫 화면 제목이 '리모트 UI'(로그인 화면)이면 그 제목을, 아니면 None."""
    try:
        r = session().get(f'http://{ip}/', timeout=TIMEOUT, verify=False)
    except requests.RequestException:
        return None
    title = page_title(decoded(r))
    return title if '리모트UI' in title.replace(' ', '') else None

HP_WAKE_TIMEOUT = 300  # 절전모드 해제 대기 한도(초)
OKI_PASSWORDS = ('654321', '999999', '123456', '666666')


def auth_prompt(url, auth=None):
    """URL 접속 시 브라우저 로그인(HTTP 401 인증 창)이 뜨는지 확인. 최종 응답을 돌려준다."""
    return session().get(url, auth=auth, timeout=TIMEOUT, verify=False, allow_redirects=True)


def protected_page(url, name):
    r = auth_prompt(url)
    if r.status_code == 401:
        scheme = r.headers.get('WWW-Authenticate', '').split(' ')[0] or 'HTTP'
        return '양호', f'{name} 접속 시 브라우저 로그인 요구 ({scheme} 401)'
    if r.status_code == 200:
        return '취약 의심', f'{name}가 로그인 없이 열림 (200)'
    return '확인 필요', f'{name} 응답 판정 불가 ({r.status_code})'


def hp_first_auth(ip):
    """최초 접속(첫 화면)에서 브라우저 로그인(HTTP 401)이 뜨면 그 응답을, 아니면 None.
    HTTPS가 안 되는 모델은 HTTP로 다시 확인한다."""
    for scheme in ('https', 'http'):
        try:
            r = auth_prompt(f'{scheme}://{ip}/')
        except requests.RequestException:
            continue
        return r if r.status_code == 401 else None
    return None


def hp_check(ip):
    # 우선 점검: 최초 접속 시 브라우저 인증(401)이 요구되면 관리 화면 전체가 보호된 것이므로 양호 (요청 규칙).
    first = hp_first_auth(ip)
    if first is not None:
        scheme = first.headers.get('WWW-Authenticate', '').split(' ')[0] or 'HTTP'
        return '양호', f'최초 접속 시 브라우저 로그인 요구 ({scheme} 401)'
    base = f'https://{ip}'
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page(ignore_https_errors=True)
            try:
                response = page.goto(base + '/', timeout=30000)
                if response is not None and response.status == 401:
                    return '양호', '최초 접속 시 브라우저 로그인 요구 (401)'
            except PlaywrightError as exc:
                if isinstance(exc, BrowserTimeout):
                    raise
                # Chromium은 TLS 1.0 등 구형 프로토콜을 지원하지 않는다. 절전 해제 없이 바로 판정한다.
                status, detail = protected_page(base + '/hp/device/security/adminPassword', '관리자 비밀번호 페이지')
                return status, detail + ' · 브라우저 접속 불가로 절전 해제 단계 생략'
            page.wait_for_timeout(5000)  # 첫 화면이 다 뜰 때까지 5초 대기
            wake = page.locator('input[type=submit][value*="wake" i], button:has-text("Wake"), input[type=submit][name*="wake" i]')
            if wake.count():
                wake.first.click(timeout=10000)
                try:
                    page.wait_for_url('**/hp/device/index.html*', timeout=HP_WAKE_TIMEOUT * 1000)
                except BrowserTimeout:
                    return '접속 오류', f'절전모드 해제(WakeUp) 후 {HP_WAKE_TIMEOUT // 60}분 안에 메인 화면으로 이동하지 않음'
        finally:
            browser.close()
    return protected_page(base + '/hp/device/security/adminPassword', '관리자 비밀번호 페이지')


def oki_check(ip):
    url = f'http://{ip}/setupfrm.htm'
    r = auth_prompt(url)
    if r.status_code == 200:
        return '취약 의심', 'setupfrm.htm이 로그인 없이 열림 (200)'
    if r.status_code != 401:
        return '확인 필요', f'setupfrm.htm 응답 판정 불가 ({r.status_code})'
    digest = 'digest' in r.headers.get('WWW-Authenticate', '').lower()
    for password in OKI_PASSWORDS:
        auth = HTTPDigestAuth('admin', password) if digest else ('admin', password)
        if auth_prompt(url, auth).status_code == 200:
            return '취약 의심', f'기본 계정 admin/{password} 로그인 성공'
    return '양호', f'기본 계정(admin / {", ".join(OKI_PASSWORDS)}) 로그인 모두 거부'


def check(brand, ip):
    try:
        if brand == 'canon':
            # 우선 점검: 첫 화면이 '리모트 UI' 로그인 화면이면 인증이 걸려 있으므로 양호.
            title = canon_remote_ui_title(ip)
            if title:
                return '양호', f'첫 화면 제목이 "{title[:60]}" (리모트 UI 로그인 화면)'
            r = session().post(f'http://{ip}/logon.cgi', data={'Lang':'English','Mode':'Admin','Password':''}, timeout=TIMEOUT, allow_redirects=False)
            if r.status_code == 404:
                # 빈 비밀번호 로그인 경로가 없는 모델은 해당 취약점이 없는 것으로 보고 양호 처리 (요청 규칙).
                return '양호', 'logon.cgi가 없는 모델 (빈 비밀번호 로그인 경로 없음, 404)'
            if r.status_code in (301,302,303,307,308):
                return '취약 의심', f'빈 비밀번호 로그인 후 리디렉션 ({r.status_code})'
            if r.status_code in (401,403) or 'alert' in r.text.lower():
                return '양호', f'빈 비밀번호 로그인 거부 ({r.status_code})'
            return '확인 필요', f'로그인 성공 여부 판정 불가 ({r.status_code})'
        if brand == 'fuji':
            r = session().get(f'https://{ip}/prop.htm', auth=('11111','x-admin'), verify=False, timeout=TIMEOUT, allow_redirects=False)
            if r.status_code == 200:
                return '취약 의심', '기본 계정으로 보호된 prop.htm 접근 성공'
            if r.status_code in (401,403):
                return '양호', f'기본 계정 접근 거부 ({r.status_code})'
            return '확인 필요', f'예상 밖 응답 ({r.status_code})'
        if brand == 'samsung':
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page(ignore_https_errors=True)
                    page.goto(f'http://{ip}/', timeout=10000)
                    page.locator('td#GNB_4').click(timeout=5000)
                    frame = page.frame_locator('iframe#frame_id_Login')
                    frame.locator('#IDUserId').fill('admin', timeout=5000)
                    frame.locator('#IDUserPw').fill('admin@123', timeout=5000)
                    frame.locator('img#IDLogin').click(timeout=5000)
                    try:
                        page.locator('td#GNB_id').wait_for(timeout=8000)
                        return '취약 의심', '기본 계정 로그인 후 관리자 메뉴 표시'
                    except BrowserTimeout:
                        msg = frame.locator('#login_MSG').inner_text(timeout=2000)
                        if '실패' in msg:
                            return '양호', '기본 계정 로그인 실패 메시지'
                        return '확인 필요', '로그인 성공 여부 판정 불가'
                finally:
                    browser.close()
        if brand == 'hp':
            return hp_check(ip)
        if brand == 'epson':
            # 우선 점검: 관리 화면 경로가 200이면 양호 (요청 규칙). 접속 실패·다른 코드는 기존 점검으로 넘어간다.
            try:
                r = session().get(f'http://{ip}/PRESENTATION/ADVANCED/COMMON/TOP', timeout=TIMEOUT, allow_redirects=True)
                if r.status_code == 200:
                    return '양호', '/PRESENTATION/ADVANCED/COMMON/TOP 응답 200'
            except requests.RequestException:
                pass
            return protected_page(f'http://{ip}/networksummary.html?tab=Setup&lmenu=NetworkSummary', '네트워크 설정 페이지')
        if brand == 'oki':
            return oki_check(ip)
        return '확인 필요', '지원하지 않는 제조사'
    except (requests.RequestException, BrowserTimeout) as exc:
        return '접속 오류', type(exc).__name__
    except Exception as exc:
        return '확인 필요', f'검사 오류: {type(exc).__name__}'
