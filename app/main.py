import os, re, sqlite3, ipaddress, secrets, hashlib, hmac, html, threading, time, logging
from urllib.parse import urlencode, urlsplit, parse_qs
from datetime import datetime, timezone, timedelta
from contextlib import contextmanager
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, JSONResponse
from .scanners import check
from .charts import status_chart, trend_chart
from .oidc import configured as oidc_configured, begin_login, finish_login, settings as oidc_settings

DB = os.getenv('DATABASE_PATH', 'printer_audit.db')
app = FastAPI(title='Printer Audit')
log = logging.getLogger('printer_audit')
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
worker_started = False
stop_event = threading.Event()
KST = timezone(timedelta(hours=9), 'KST')
ACTIVE = ('queued', 'running')
JOB_STATUS = {'queued':'대기','running':'진행 중','finished':'완료','failed':'실패','cancelled':'취소됨','aborted':'중단됨'}
RESULT_CLASS = {'양호':'good','취약 의심':'bad','확인 필요':'warn','접속 오류':'muted'}
# 한 번에 붙여넣는 IP 개수 상한 (오입력·과도한 요청 방지용). 등록 총량 제한은 없다.
MAX_REGISTER = int(os.getenv('MAX_REGISTER', '5000'))
BRAND_LABEL = {'canon':'Canon','fuji':'Fuji Xerox','samsung':'Samsung','hp':'HP','epson':'Epson','oki':'OKI'}

def keycloak_origin():
    parts = urlsplit(os.getenv('OIDC_ISSUER', ''))
    return f'{parts.scheme}://{parts.netloc}' if parts.scheme in ('http', 'https') and parts.netloc else ''

@app.middleware('http')
async def local_assets_only(request: Request, call_next):
    response = await call_next(request)
    # 로그아웃 폼은 Keycloak 로그아웃 주소로 리디렉션되므로 form-action에 Keycloak 출처를 허용해야 한다.
    # (form-action 'self'만 두면 브라우저가 리디렉션을 막아 Keycloak 세션이 남는다.)
    form_action = "'self'" + (' ' + keycloak_origin() if keycloak_origin() else '')
    response.headers['Content-Security-Policy'] = f"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action {form_action}"
    return response

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    try:
        yield c
        c.commit()
    finally: c.close()
def add_column(c, table, column, decl):
    if column not in {row[1] for row in c.execute(f'PRAGMA table_info({table})')}:
        c.execute(f'ALTER TABLE {table} ADD COLUMN {column} {decl}')
def init():
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, password_hash TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, admin_id INTEGER, expires INTEGER, id_token TEXT);
        CREATE TABLE IF NOT EXISTS oidc_pending(state_hash TEXT PRIMARY KEY, nonce TEXT, verifier TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS printers(id INTEGER PRIMARY KEY, ip TEXT UNIQUE, brand TEXT, label TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, status TEXT, created_at TEXT, started_at TEXT, finished_at TEXT);
        CREATE TABLE IF NOT EXISTS job_targets(job_id INTEGER, printer_id INTEGER, ip TEXT, brand TEXT);
        CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY, job_id INTEGER, printer_id INTEGER, ip TEXT, brand TEXT, status TEXT, detail TEXT, checked_at TEXT);
        CREATE TABLE IF NOT EXISTS job_logs(id INTEGER PRIMARY KEY, job_id INTEGER, ts TEXT, level TEXT, message TEXT);
        CREATE INDEX IF NOT EXISTS job_logs_job ON job_logs(job_id, id);''')
        add_column(c, 'sessions', 'id_token', 'TEXT')
        add_column(c, 'sessions', 'display_name', 'TEXT')
        add_column(c, 'jobs', 'error', 'TEXT')
        add_column(c, 'jobs', 'cancel_requested', 'INTEGER NOT NULL DEFAULT 0')
        add_column(c, 'jobs', 'rerun_of', 'INTEGER')
        add_column(c, 'jobs', 'scope', "TEXT NOT NULL DEFAULT 'all'")
        add_column(c, 'printers', 'note', 'TEXT')
        add_column(c, 'printers', 'manual_verdict', 'TEXT')
        add_column(c, 'printers', 'manual_reason', 'TEXT')
        add_column(c, 'printers', 'manual_by', 'TEXT')
        add_column(c, 'printers', 'manual_at', 'TEXT')
        add_column(c, 'printers', 'updated_by', 'TEXT')
        add_column(c, 'printers', 'updated_at', 'TEXT')
        c.executescript('''CREATE TABLE IF NOT EXISTS printer_changes(id INTEGER PRIMARY KEY, printer_id INTEGER, ts TEXT, actor TEXT, action TEXT, detail TEXT);
        CREATE INDEX IF NOT EXISTS printer_changes_printer ON printer_changes(printer_id, id);
        CREATE INDEX IF NOT EXISTS results_printer ON results(printer_id, id);''')
        if not c.execute('SELECT 1 FROM admins WHERE username NOT LIKE ?',('oidc:%',)).fetchone() and os.getenv('OIDC_ONLY') != '1':
            username=os.getenv('ADMIN_USERNAME'); password=os.getenv('ADMIN_PASSWORD')
            if not username or not password or len(password)<12:
                raise RuntimeError('Set ADMIN_USERNAME and ADMIN_PASSWORD (12+ characters) for first run')
            salt=secrets.token_hex(16)
            digest=hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
            c.execute('INSERT INTO admins(username,salt,password_hash) VALUES(?,?,?)',(username,salt,digest))

def job_log(job_id, message, level='info', conn=None):
    getattr(log, 'error' if level == 'error' else 'warning' if level == 'warning' else 'info')('job %s: %s', job_id, message)
    if conn is not None:
        conn.execute('INSERT INTO job_logs(job_id,ts,level,message) VALUES(?,?,?,?)', (job_id, now(), level, message))
        return
    with db() as c:
        c.execute('INSERT INTO job_logs(job_id,ts,level,message) VALUES(?,?,?,?)', (job_id, now(), level, message))

def finish_job(job_id, status, error=None):
    # 이미 다른 경로(서버 종료 처리 등)에서 종료 처리됐으면 덮어쓰지 않는다.
    with db() as c:
        c.execute("UPDATE jobs SET status=?,finished_at=?,error=? WHERE id=? AND status='running'", (status, now(), error, job_id))

def run_job(job_id):
    with db() as c:
        targets=c.execute('SELECT * FROM job_targets WHERE job_id=? ORDER BY rowid',(job_id,)).fetchall()
    total=len(targets)
    job_log(job_id, f'점검 시작: 대상 {total}대')
    counts={}
    for index, target in enumerate(targets, 1):
        if stop_event.is_set():
            job_log(job_id, '서버 종료 신호를 받아 점검을 중단합니다.', 'warning')
            finish_job(job_id, 'aborted', '서버가 종료되어 점검이 중단되었습니다.')
            return
        with db() as c:
            cancel=c.execute('SELECT cancel_requested FROM jobs WHERE id=?',(job_id,)).fetchone()['cancel_requested']
        if cancel:
            job_log(job_id, f'사용자 요청으로 점검을 취소했습니다. ({index-1}/{total}대 완료)', 'warning')
            finish_job(job_id, 'cancelled', '사용자가 점검을 취소했습니다.')
            return
        ip, brand = target['ip'], target['brand']
        job_log(job_id, f'[{index}/{total}] {ip} ({BRAND_LABEL.get(brand, brand)}) 점검 중…')
        started=time.monotonic()
        status, detail = check(brand, ip)
        with db() as c:
            c.execute('INSERT INTO results(job_id,printer_id,ip,brand,status,detail,checked_at) VALUES(?,?,?,?,?,?,?)',(job_id,target['printer_id'],ip,brand,status,detail,now()))
        counts[status]=counts.get(status,0)+1
        level = 'warning' if status in ('취약 의심', '접속 오류') else 'info'
        job_log(job_id, f'[{index}/{total}] {ip} → {status} · {detail} ({time.monotonic()-started:.1f}초)', level)
    summary=', '.join(f'{k} {v}대' for k, v in counts.items()) or '결과 없음'
    job_log(job_id, f'점검 완료: {summary}')
    finish_job(job_id, 'finished')

def worker():
    while not stop_event.is_set():
        job_id=None
        try:
            with db() as c:
                job=c.execute("SELECT id FROM jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
                if job:
                    c.execute("UPDATE jobs SET status='running', started_at=? WHERE id=?",(now(),job['id']))
            if not job:
                stop_event.wait(1); continue
            job_id=job['id']
            run_job(job_id)
        except Exception as exc:
            log.exception('job %s failed', job_id)
            if job_id:
                try:
                    message=f'{type(exc).__name__}: {str(exc)[:300]}'
                    job_log(job_id, f'오류로 점검이 종료되었습니다: {message}', 'error')
                    finish_job(job_id, 'failed', message)
                except Exception:
                    log.exception('could not record failure of job %s', job_id)
            stop_event.wait(1)

def abort_running(reason):
    with db() as c:
        for row in c.execute("SELECT id FROM jobs WHERE status='running'").fetchall():
            job_log(row['id'], reason, 'error', conn=c)
            c.execute("UPDATE jobs SET status='aborted',finished_at=?,error=? WHERE id=? AND status='running'",(now(),reason,row['id']))

@app.on_event('startup')
def startup():
    global worker_started
    if os.getenv('OIDC_ONLY') == '1' and not oidc_configured():
        raise RuntimeError('OIDC_ONLY requires OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URI')
    init()
    # 강제 종료(kill, 정전 등)로 정리되지 못한 작업은 '중단됨'으로 남긴다. 재실행은 화면의 재점검 버튼으로.
    abort_running('서버가 비정상 종료되어 점검이 중단되었습니다. 재점검으로 다시 실행하세요.')
    if not worker_started:
        threading.Thread(target=worker,daemon=True,name='scan-worker').start(); worker_started=True

@app.on_event('shutdown')
def shutdown():
    stop_event.set()
    abort_running('서버가 종료되어 점검이 중단되었습니다. 재점검으로 다시 실행하세요.')

def current(request):
    token=request.cookies.get('printer_audit_session','')
    if not token: return None
    with db() as c:
        user=c.execute('SELECT admins.username, sessions.display_name FROM sessions JOIN admins ON admins.id=sessions.admin_id WHERE token_hash=? AND expires>?',(hashlib.sha256(token.encode()).hexdigest(),int(time.time()))).fetchone()
        if user and os.getenv('OIDC_ONLY') == '1' and not user['username'].startswith('oidc:'):
            return None
        return user
def check_origin(request):
    origin=request.headers.get('origin')
    if request.method=='POST' and origin and origin != str(request.base_url).rstrip('/'):
        raise HTTPException(status_code=403,detail='잘못된 요청 출처')
def require(request):
    user=current(request)
    if not user: raise HTTPException(status_code=401,detail='로그인이 필요합니다')
    check_origin(request)
    return user
def user_name(user):
    if not user: return ''
    if user['display_name']: return user['display_name']
    return '관리자' if user['username'].startswith('oidc:') else user['username']
def esc(x): return html.escape(str(x or ''))
ASSET_DIR=os.path.dirname(__file__)
ASSET_VERSION=hashlib.sha256(b''.join(open(os.path.join(ASSET_DIR,n),'rb').read() for n in ('style.css','job.js'))).hexdigest()[:10]
NO_CACHE={'Cache-Control':'no-cache'}
@app.get('/icon.svg')
def icon(): return FileResponse(os.path.join(ASSET_DIR, 'icon.svg'), media_type='image/svg+xml')
@app.get('/style.css')
def style(): return FileResponse(os.path.join(ASSET_DIR, 'style.css'), media_type='text/css', headers=NO_CACHE)
@app.get('/status.js')
def status_script(): return FileResponse(os.path.join(ASSET_DIR, 'status.js'), media_type='text/javascript')
@app.get('/job.js')
def job_script(): return FileResponse(os.path.join(ASSET_DIR, 'job.js'), media_type='text/javascript', headers=NO_CACHE)
def layout(title,body,login=True,active='dashboard',user=None):
    head=f'<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#101d35"><link rel="icon" type="image/svg+xml" href="/icon.svg"><link rel="stylesheet" href="/style.css?v={ASSET_VERSION}"><title>{esc(title)} · 프린터 점검</title></head>'
    brand='<div class="brand"><img src="/icon.svg" alt="">프린터 점검</div>'
    if not login:
        return HTMLResponse(f'<!doctype html>{head}<body><div class="login-layout"><div class="login-card">{brand}{body}<div class="login-foot">Printer Security Dashboard</div></div></div></body></html>')
    nav=''.join(f'<a class="nav-link {"active" if active == key else ""}" href="{href}" {"aria-current=page" if active == key else ""}>{icon} &nbsp; {label}</a>' for key,href,icon,label in [('dashboard','/','▦','대시보드'),('status','/status','◉','점검 현황'),('printers','/printers','＋','프린터 등록'),('history','/history','◷','점검 이력')])
    name=user_name(user) or '관리자'
    return HTMLResponse(f'<!doctype html>{head}<body><div class="shell"><aside class="sidebar">{brand}<nav><div class="nav-label">Workspace</div>{nav}</nav><div class="sidebar-footer">Canon · Fuji Xerox · Samsung<br>HP · Epson · OKI<br>관리자 전용 점검 시스템</div></aside><div class="main-area"><header class="topbar"><span class="eyebrow">SECURITY OPERATIONS</span><div class="user"><span class="avatar">{esc(name[:1].upper())}</span><span class="user-name">{esc(name)}</span><form method="post" action="/logout"><button class="logout-text" type="submit">로그아웃</button></form></div></header><main class="content">{body}</main></div></div></body></html>')
@app.get('/login')
def login_page():
    if os.getenv('OIDC_ONLY') == '1':
        return RedirectResponse('/auth/keycloak')
    sso='<a class="btn full" href="/auth/keycloak">Keycloak로 로그인 →</a>' if oidc_configured() else ''
    local='' if os.getenv('OIDC_ONLY') == '1' else '<form method="post"><div class="field"><label>아이디</label><input name="username" placeholder="관리자 아이디" required autocomplete="username"></div><div class="field"><label>비밀번호</label><input name="password" type="password" placeholder="비밀번호" required autocomplete="current-password"></div><button class="btn full">관리자 로그인 →</button></form>'
    return layout('관리자 로그인',f'<h1>관리자 로그인</h1><p>등록된 장비의 점검 결과를 안전하게 관리하세요.</p>{sso}{local}',False)
@app.post('/login')
def login(username:str=Form(),password:str=Form()):
    if os.getenv('OIDC_ONLY') == '1': raise HTTPException(404)
    with db() as c:
        row=c.execute('SELECT * FROM admins WHERE username=?',(username,)).fetchone()
        valid=row and hmac.compare_digest(hashlib.scrypt(password.encode(),salt=bytes.fromhex(row['salt']),n=16384,r=8,p=1).hex(),row['password_hash'])
        if not valid: return layout('로그인 실패','<section>아이디 또는 비밀번호를 확인하세요. <a href="/login">다시 시도</a></section>',False)
        token=secrets.token_urlsafe(32)
        c.execute('INSERT INTO sessions(token_hash,admin_id,expires) VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),row['id'],int(time.time())+28800))
    response=RedirectResponse('/',303)
    response.set_cookie('printer_audit_session',token,httponly=True,samesite='lax',secure=os.getenv('COOKIE_SECURE','0')=='1',max_age=28800)
    return response
@app.get('/auth/keycloak')
def keycloak_start():
    if not oidc_configured(): raise HTTPException(404)
    state, nonce, verifier, url = begin_login()
    with db() as c:
        c.execute('DELETE FROM oidc_pending WHERE expires<?',(int(time.time()),))
        c.execute('INSERT INTO oidc_pending VALUES(?,?,?,?)',(hashlib.sha256(state.encode()).hexdigest(),nonce,verifier,int(time.time())+300))
    response=RedirectResponse(url)
    response.set_cookie('printer_audit_oidc_state',state,httponly=True,samesite='lax',secure=os.getenv('COOKIE_SECURE','0')=='1',max_age=300)
    return response
@app.get('/auth/callback')
def keycloak_callback(request:Request,code:str='',state:str=''):
    cookie=request.cookies.get('printer_audit_oidc_state','')
    if not code or not state or not cookie or not hmac.compare_digest(state,cookie): raise HTTPException(400,'SSO 요청 검증 실패')
    with db() as c:
        pending=c.execute('SELECT * FROM oidc_pending WHERE state_hash=? AND expires>?',(hashlib.sha256(state.encode()).hexdigest(),int(time.time()))).fetchone()
        c.execute('DELETE FROM oidc_pending WHERE state_hash=?',(hashlib.sha256(state.encode()).hexdigest(),))
    if not pending: raise HTTPException(400,'SSO 요청 만료')
    try: claims, id_token=finish_login(code,pending['verifier'],pending['nonce'])
    except Exception: raise HTTPException(401,'Keycloak 인증 확인 실패')
    subject=claims['sub']
    display_name=str(claims.get('preferred_username') or claims.get('name') or '')[:60] or None
    username='oidc:'+hashlib.sha256((os.environ['OIDC_ISSUER']+'|'+subject).encode()).hexdigest()
    with db() as c:
        row=c.execute('SELECT id FROM admins WHERE username=?',(username,)).fetchone()
        if row: admin_id=row['id']
        else:
            salt=secrets.token_hex(16)
            digest=hashlib.scrypt(secrets.token_bytes(32),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
            admin_id=c.execute('INSERT INTO admins(username,salt,password_hash) VALUES(?,?,?)',(username,salt,digest)).lastrowid
        token=secrets.token_urlsafe(32)
        c.execute('INSERT INTO sessions(token_hash,admin_id,expires,id_token,display_name) VALUES(?,?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),admin_id,int(time.time())+28800,id_token,display_name))
    response=RedirectResponse('/',303)
    response.delete_cookie('printer_audit_oidc_state')
    response.set_cookie('printer_audit_session',token,httponly=True,samesite='lax',secure=os.getenv('COOKIE_SECURE','0')=='1',max_age=28800)
    return response
@app.post('/logout')
def logout(request:Request):
    # 세션이 이미 만료됐어도 401 대신 쿠키를 지우고 Keycloak 로그아웃까지 진행한다.
    check_origin(request)
    token=request.cookies.get('printer_audit_session','')
    session=None
    if token:
        token_hash=hashlib.sha256(token.encode()).hexdigest()
        with db() as c:
            session=c.execute('SELECT sessions.id_token, admins.username FROM sessions JOIN admins ON admins.id=sessions.admin_id WHERE token_hash=?',(token_hash,)).fetchone()
            c.execute('DELETE FROM sessions WHERE token_hash=?',(token_hash,))
    destination='/signed-out'
    if oidc_configured() and (session is None or session['username'].startswith('oidc:')):
        try:
            endpoint=oidc_settings().get('end_session_endpoint')
            if endpoint:
                query={'client_id':os.environ['OIDC_CLIENT_ID']}
                if session and session['id_token']:
                    query['id_token_hint']=session['id_token']
                if os.getenv('OIDC_LOGOUT_REDIRECT_URI'):
                    query['post_logout_redirect_uri']=os.environ['OIDC_LOGOUT_REDIRECT_URI']
                destination=endpoint+'?'+urlencode(query)
        except Exception:
            log.warning('Keycloak logout endpoint lookup failed', exc_info=True)
    response=RedirectResponse(destination,303)
    response.delete_cookie('printer_audit_session',httponly=True,samesite='lax',secure=os.getenv('COOKIE_SECURE','0')=='1')
    return response
@app.get('/signed-out')
def signed_out():
    return layout('로그아웃','<h1>로그아웃했습니다</h1><p>다시 이용하려면 로그인하세요.</p><a class="btn full" href="/login">로그인</a>',False)
def page_heading(kicker, title, description, action=''):
    return f'<div class="page-head"><div><p class="kicker">{esc(kicker)}</p><h1>{esc(title)}</h1><p class="subtitle">{esc(description)}</p></div>{action}</div>'

def parse_time(value):
    if not value: return None
    try:
        parsed=datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError: return None

def display_time(value, seconds=False):
    parsed=parse_time(value)
    if not parsed: return esc(value) if value else '—'
    return parsed.astimezone(KST).strftime('%Y-%m-%d %H:%M:%S' if seconds else '%Y-%m-%d %H:%M')

def display_duration(start, end=None):
    start=parse_time(start)
    if not start: return '—'
    seconds=int(((parse_time(end) if end else datetime.now(timezone.utc))-start).total_seconds())
    if seconds < 60: return f'{max(seconds,0)}초'
    if seconds < 3600: return f'{seconds//60}분 {seconds%60}초'
    return f'{seconds//3600}시간 {seconds%3600//60}분'

def display_job_status(value):
    return JOB_STATUS.get(value, esc(value))

def status_badge(value):
    return f'<span class="status {esc(value)}" data-job-status>{display_job_status(value)}</span>'

def result_badge(value):
    return f'<span class="result {RESULT_CLASS.get(value,"muted")}">{esc(value)}</span>'

def job_scope(job):
    if job['rerun_of']:
        label='문제 장비 재점검' if job['scope']=='issues' else '재점검'
        return f'{label} <a href="/jobs/{job["rerun_of"]}">#{job["rerun_of"]}</a>'
    if job['scope']=='selected': return '선택 점검'
    return '전체 점검'

def job_rows(jobs):
    if not jobs:
        return '<tr><td colspan="6" class="empty">아직 실행한 점검이 없습니다.</td></tr>'
    return ''.join(
        f'<tr><td><a class="ip" href="/jobs/{job["id"]}">#{job["id"]}</a></td>'
        f'<td>{status_badge(job["status"])}</td><td>{job_scope(job)}</td>'
        f'<td>{job["done"]} / {job["total"]}대</td>'
        f'<td>{display_time(job["created_at"])}</td><td>{display_duration(job["started_at"], job["finished_at"]) if job["started_at"] else "—"}</td></tr>'
        for job in jobs
    )

JOB_LIST_SQL='SELECT j.*, (SELECT count(*) FROM job_targets t WHERE t.job_id=j.id) total, (SELECT count(*) FROM results r WHERE r.job_id=j.id) done FROM jobs j'

def jobs_table(jobs):
    return '<div class="table-wrap"><table><thead><tr><th class="w-job">작업</th><th class="w-verdict">상태</th><th>구분</th><th>진행</th><th class="w-time">요청 시각 (KST)</th><th>소요 시간</th></tr></thead><tbody>' + job_rows(jobs) + '</tbody></table></div>'

@app.get('/')
def home(request:Request):
    user=current(request)
    if not user: return RedirectResponse('/login')
    with db() as c:
        printer_count=c.execute('SELECT count(*) FROM printers').fetchone()[0]
        job_count=c.execute('SELECT count(*) FROM jobs').fetchone()[0]
        latest=c.execute("SELECT id,finished_at FROM jobs WHERE status='finished' ORDER BY id DESC LIMIT 1").fetchone()
        counts={row['status']:row['n'] for row in c.execute('SELECT status,count(*) n FROM results WHERE job_id=? GROUP BY status',(latest['id'] if latest else -1,))}
        trends=c.execute("""SELECT j.id, count(r.id) total,
            coalesce(sum(CASE WHEN r.status='양호' THEN 1 ELSE 0 END),0) good,
            coalesce(sum(CASE WHEN r.status='취약 의심' THEN 1 ELSE 0 END),0) bad
            FROM jobs j LEFT JOIN results r ON r.job_id=j.id
            WHERE j.status='finished' GROUP BY j.id ORDER BY j.id DESC LIMIT 8""").fetchall()
        recent=c.execute(JOB_LIST_SQL+' ORDER BY j.id DESC LIMIT 5').fetchall()
    total_latest=sum(counts.values())
    stats=f'''<div class="stats">
      <div class="stat"><div class="label"><span class="dot"></span>등록된 프린터</div><div class="value">{printer_count}</div><a href="/printers">장비 관리 →</a></div>
      <div class="stat"><div class="label"><span class="dot amber"></span>전체 점검</div><div class="value">{job_count}</div><a href="/history">이력 보기 →</a></div>
      <div class="stat"><div class="label"><span class="dot red"></span>최근 취약 의심</div><div class="value">{counts.get('취약 의심',0)}</div><a href="/status?verdict=bad">점검 현황 보기 →</a></div>
      <div class="stat"><div class="label"><span class="dot green"></span>최근 양호</div><div class="value">{counts.get('양호',0)}</div><a href="/status?verdict=good">점검 현황 보기 →</a></div>
    </div>'''
    latest_label=f'점검 #{latest["id"]} · {display_time(latest["finished_at"])}' if latest else '완료된 점검 없음'
    chart_cards=f'''<div class="chart-grid">
      <section class="card"><div class="card-head"><div><h2>최신 점검 판정</h2><p class="card-subtitle">{latest_label}</p></div><span class="card-note">{total_latest}건</span></div>{status_chart(counts)}</section>
      <section class="card"><div class="card-head"><div><h2>최근 점검 추이</h2><p class="card-subtitle">최근 완료 작업 8건</p></div></div>{trend_chart(trends)}<div class="chart-key"><span><i class="key-good"></i>양호</span><span><i class="key-bad"></i>취약 의심</span><span><i class="key-other"></i>기타</span></div></section>
    </div>'''
    if printer_count:
        scan_action='<form method="post" action="/jobs"><button class="btn">▶ &nbsp; 새 점검 시작</button></form>'
    else:
        scan_action='<a class="btn" href="/printers">＋ &nbsp; 프린터 등록</a>'
    recent_card=f'<section class="card"><div class="card-head"><h2>최근 작업</h2><a href="/history">전체 이력 보기 →</a></div>{jobs_table(recent)}</section>'
    body=page_heading('Overview','프린터 보안 현황','장비와 점검 결과를 한눈에 확인하세요.',scan_action)+stats+chart_cards+recent_card
    return layout('대시보드',body,active='dashboard',user=user)

def register_page(user, notice=''):
    with db() as c: count=c.execute('SELECT count(*) FROM printers').fetchone()[0]
    brand_options=''.join(f'<option value="{k}">{v}</option>' for k,v in BRAND_LABEL.items())
    form=f'''<section class="card"><div class="card-head"><h2>직접 입력</h2><span class="card-note">한 번에 최대 {MAX_REGISTER:,}대</span></div>
    <form method="post" action="/printers"><div class="form-row">
    <div class="field"><label>제조사</label><select name="brand">{brand_options}</select></div>
    <div class="field"><label>그룹 또는 위치</label><input name="label" placeholder="예: 본사 3층"></div></div>
    <label>IP 주소 목록</label><textarea name="ips" required placeholder="192.168.1.10&#10;192.168.1.11"></textarea>
    <p class="hint">주소를 줄바꿈 또는 쉼표로 구분하세요. 이미 등록된 IP는 제조사와 그룹/위치가 새 값으로 바뀝니다.</p><button class="btn">＋ &nbsp; 프린터 등록</button></form></section>'''
    names=' · '.join(BRAND_LABEL.values())
    upload=f'''<section class="card"><div class="card-head"><div><h2>CSV 파일로 등록</h2><p class="card-subtitle">IP마다 제조사, 그룹/위치, 비고를 다르게 넣을 때 편합니다.</p></div><a class="btn secondary" href="/printers/template.csv">⇩ &nbsp; 양식 내려받기</a></div>
    <form method="post" action="/printers/import" enctype="multipart/form-data">
    <div class="field"><label>CSV 파일</label><input type="file" name="file" accept=".csv,text/csv" required></div>
    <p class="hint">열 순서: <strong>IP, 제조사, 그룹/위치, 비고</strong> (첫 줄 제목은 있어도 없어도 됩니다). 제조사는 {esc(names)} 중 하나이며 한글(캐논, 삼성 등)도 됩니다.
    Excel에서 "CSV(쉼표로 분리)"로 저장한 파일을 그대로 올리면 됩니다. 이미 등록된 IP는 새 값으로 바뀌며, 빈 칸은 기존 값을 유지합니다.</p>
    <button class="btn">⇧ &nbsp; CSV 업로드</button></form></section>'''
    info=f'<p class="hint">등록된 프린터 {count}대는 <a href="/status">점검 현황</a>에서 확인·수정·삭제할 수 있습니다.</p>'
    body=page_heading('Assets','프린터 등록','점검할 장비의 IP 주소를 등록하세요.')+notice+'<div class="grid">'+form+upload+'</div>'+info
    return layout('프린터 등록',body,active='printers',user=user)

@app.get('/printers')
def printer_page(request:Request):
    user=current(request)
    if not user: return RedirectResponse('/login')
    added=request.query_params.get('added')
    notice=f'<div class="alert ok">{esc(added)}대를 등록했습니다. <a href="/status">점검 현황에서 확인 →</a></div>' if added and added.isdigit() else ''
    return register_page(user, notice)

BRAND_ALIASES = {'canon':'canon','캐논':'canon','fuji':'fuji','fujixerox':'fuji','fujifilm':'fuji','xerox':'fuji','후지':'fuji','후지제록스':'fuji','후지필름':'fuji','제록스':'fuji',
                 'fujifilmbusinessinnovation':'fuji','fujifilmbi':'fuji','후지필름비즈니스이노베이션':'fuji','후지제록스프린터':'fuji',
                 'samsung':'samsung','삼성':'samsung','삼성전자':'samsung','samsungelectronics':'samsung',
                 'hp':'hp','hewlettpackard':'hp','hpinc':'hp','휴렛팩커드':'hp','에이치피':'hp',
                 'epson':'epson','엡손':'epson','seikoepson':'epson','oki':'oki','오키':'oki','okidata':'oki',
                 '캐논코리아':'canon','canonkorea':'canon'}
def parse_brand(value):
    key=re.sub(r'[\s\-_.]','',str(value or '')).lower()
    return BRAND_ALIASES.get(key)

def read_csv_upload(raw):
    for enc in ('utf-8-sig','cp949'):
        try: text=raw.decode(enc); break
        except UnicodeDecodeError: continue
    else: raise HTTPException(400,'CSV 파일 인코딩을 읽을 수 없습니다 (UTF-8 또는 EUC-KR로 저장하세요)')
    import csv, io
    sample=text[:4096]
    delimiter='\t' if sample.count('\t')>sample.count(',') else (';' if sample.count(';')>sample.count(',') else ',')
    return list(csv.reader(io.StringIO(text), delimiter=delimiter))

@app.get('/printers/template.csv')
def printer_template(request:Request):
    require(request)
    from fastapi.responses import Response
    body='IP,제조사,그룹/위치,비고\r\n192.168.1.10,Canon,본사 3층,iR-ADV C5535\r\n192.168.1.11,HP,본사 4층 총무팀,\r\n'
    return Response(('\ufeff'+body).encode('utf-8'),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':'attachment; filename="printer-register-template.csv"'})

@app.post('/printers/import')
async def import_printers(request:Request):
    user=require(request)
    form=await request.form()
    upload=form.get('file')
    if upload is None or not hasattr(upload,'read'): raise HTTPException(400,'CSV 파일을 선택하세요')
    raw=await upload.read(2*1024*1024+1)
    if len(raw)>2*1024*1024: raise HTTPException(400,'CSV 파일은 2MB 이하여야 합니다')
    rows=read_csv_upload(raw)
    if rows and rows[0] and not re.match(r'^\s*\d+\.\d+\.\d+\.\d+\s*$',rows[0][0] or ''):
        rows=[[]]+rows[1:]  # 제목 줄 건너뛰기 (줄 번호 유지용 빈 줄)
    items, errors, seen = [], [], set()
    for line, row in enumerate(rows, 1):
        cells=[(c or '').strip() for c in row]+['']*4
        if not any(cells[:4]): continue
        ip, brand_raw, label, note = cells[0], cells[1], cells[2][:100], cells[3][:200]
        try:
            if ipaddress.ip_address(ip).version!=4: raise ValueError()
        except ValueError:
            errors.append(f'{line}행: IP 주소 오류 ({ip[:40] or "빈 값"})'); continue
        brand=parse_brand(brand_raw)
        if not brand:
            errors.append(f'{line}행: 제조사를 알 수 없음 ({brand_raw[:30] or "빈 값"})'); continue
        if ip in seen: errors.append(f'{line}행: 파일 안에서 중복된 IP {ip} (앞의 값 사용)'); continue
        seen.add(ip); items.append((ip,brand,label,note))
    if len(items)>MAX_REGISTER: raise HTTPException(400,f'한 번에 {MAX_REGISTER:,}대까지 등록할 수 있습니다')
    added=updated=same=0
    actor=user_name(user)
    with db() as c:
        for ip,brand,label,note in items:
            old=c.execute('SELECT * FROM printers WHERE ip=?',(ip,)).fetchone()
            if not old:
                c.execute('INSERT INTO printers(ip,brand,label,note,created_at) VALUES(?,?,?,?,?)',(ip,brand,label,note,now())); added+=1
                continue
            # 빈 칸은 기존 값을 유지한다 (일부 열만 채운 CSV를 부어도 기존 정보가 지워지지 않도록).
            label=label or (old['label'] or ''); note=note or (old['note'] or '')
            new={'brand':brand,'label':label,'note':note}
            diffs=[f'{k}: {old[k] or "(없음)"} → {v or "(없음)"}' for k,v in new.items() if (old[k] or '')!=v]
            if not diffs: same+=1; continue
            c.execute('UPDATE printers SET brand=?,label=?,note=?,updated_by=?,updated_at=? WHERE id=?',(brand,label,note,actor,now(),old['id']))
            record_change(c,old['id'],actor,'CSV 등록',', '.join(d.replace('brand:','제조사:').replace('label:','그룹/위치:').replace('note:','비고:') for d in diffs)); updated+=1
    summary=f'CSV 처리 완료: 신규 {added}대, 변경 {updated}대, 변경 없음 {same}대' + (f', 건너뜀 {len(errors)}행' if errors else '')
    notice=f'<div class="alert ok">{esc(summary)}. <a href="/status">점검 현황에서 확인 →</a></div>'
    if errors:
        shown=''.join(f'<li>{esc(e)}</li>' for e in errors[:50])
        more=f'<li>외 {len(errors)-50}건</li>' if len(errors)>50 else ''
        notice+=f'<div class="alert warn"><strong>건너뛴 행</strong><ul class="error-list">{shown}{more}</ul></div>'
    return register_page(user, notice)

@app.get('/history')
def history_page(request:Request,page:int=1):
    user=current(request)
    if not user: return RedirectResponse('/login')
    if page < 1: raise HTTPException(400,'페이지 번호 오류')
    per_page=30
    with db() as c:
        count=c.execute('SELECT count(*) FROM jobs').fetchone()[0]
        jobs=c.execute(JOB_LIST_SQL+' ORDER BY j.id DESC LIMIT ? OFFSET ?',(per_page,(page-1)*per_page)).fetchall()
    prev=f'<a class="btn secondary" href="/history?page={page-1}">← 이전</a>' if page>1 else ''
    following=f'<a class="btn secondary" href="/history?page={page+1}">다음 →</a>' if page*per_page<count else ''
    pager=f'<div class="pager">{prev}<span>{page} / {max(1,(count+per_page-1)//per_page)}</span>{following}</div>'
    body=page_heading('Reports','점검 이력','실행 상태와 완료 결과를 확인하세요.')+f'<section class="card"><div class="card-head"><h2>전체 작업</h2><span class="card-note">{count}건</span></div>{jobs_table(jobs)}{pager}</section>'
    return layout('점검 이력',body,active='history',user=user)
@app.post('/printers')
def add(request:Request,brand:str=Form(),label:str=Form(''),ips:str=Form()):
    require(request)
    if brand not in BRAND_LABEL: raise HTTPException(400,'제조사 오류')
    items=list(dict.fromkeys(x.strip() for x in ips.replace(',','\n').replace(' ','\n').replace('\t','\n').splitlines() if x.strip()))
    if not items or len(items)>MAX_REGISTER: raise HTTPException(400,f'한 번에 1~{MAX_REGISTER:,}개 IP를 입력하세요')
    for ip in items:
        try:
            addr=ipaddress.ip_address(ip)
            if addr.version!=4: raise ValueError()
        except ValueError: raise HTTPException(400,f'IPv4 주소 오류: {ip[:60]}')
    with db() as c:
        for ip in items: c.execute('INSERT INTO printers(ip,brand,label,created_at) VALUES(?,?,?,?) ON CONFLICT(ip) DO UPDATE SET brand=excluded.brand,label=excluded.label',(ip,brand,label[:100],now()))
    return RedirectResponse(f'/printers?added={len(items)}',303)
@app.post('/printers/{printer_id}/delete')
def delete(request:Request,printer_id:int):
    require(request)
    user=current(request)
    with db() as c:
        row=c.execute('SELECT ip FROM printers WHERE id=?',(printer_id,)).fetchone()
        if row: record_change(c, printer_id, user_name(user), '삭제', f'{row["ip"]} 삭제')
        c.execute('DELETE FROM printers WHERE id=?',(printer_id,))
    return RedirectResponse(f'/status?deleted={1 if row else 0}',303)
@app.post('/jobs')
def create_job(request:Request):
    require(request)
    with db() as c:
        if not c.execute('SELECT 1 FROM printers').fetchone(): raise HTTPException(400,'프린터를 먼저 등록하세요')
        job=c.execute("INSERT INTO jobs(status,created_at,scope) VALUES('queued',?,'all')",(now(),)).lastrowid
        c.execute('INSERT INTO job_targets(job_id,printer_id,ip,brand) SELECT ?,id,ip,brand FROM printers ORDER BY id',(job,))
        job_log(job, '점검이 대기열에 등록되었습니다.', conn=c)
    return RedirectResponse(f'/jobs/{job}',303)

@app.post('/jobs/{job_id}/cancel')
def cancel_job(request:Request,job_id:int):
    require(request)
    with db() as c:
        job=c.execute('SELECT status FROM jobs WHERE id=?',(job_id,)).fetchone()
        if not job: raise HTTPException(404)
        if job['status']=='queued':
            c.execute("UPDATE jobs SET status='cancelled',finished_at=?,error=? WHERE id=?",(now(),'시작 전에 취소했습니다.',job_id))
            job_log(job_id, '시작 전에 점검을 취소했습니다.', 'warning', conn=c)
        elif job['status']=='running':
            c.execute('UPDATE jobs SET cancel_requested=1 WHERE id=?',(job_id,))
            job_log(job_id, '취소 요청을 받았습니다. 현재 장비 점검이 끝나면 중지합니다.', 'warning', conn=c)
    return RedirectResponse(f'/jobs/{job_id}',303)

@app.post('/jobs/{job_id}/rerun')
def rerun_job(request:Request,job_id:int,scope:str=Form('all')):
    require(request)
    if scope not in ('all','issues'): raise HTTPException(400,'재점검 범위 오류')
    with db() as c:
        job=c.execute('SELECT status FROM jobs WHERE id=?',(job_id,)).fetchone()
        if not job: raise HTTPException(404)
        if job['status'] in ACTIVE: raise HTTPException(409,'진행 중인 점검은 재점검할 수 없습니다')
        if scope=='issues':
            targets=c.execute("SELECT t.printer_id,t.ip,t.brand FROM job_targets t JOIN results r ON r.job_id=t.job_id AND r.ip=t.ip WHERE t.job_id=? AND r.status!='양호' ORDER BY t.rowid",(job_id,)).fetchall()
        else:
            targets=c.execute('SELECT printer_id,ip,brand FROM job_targets WHERE job_id=? ORDER BY rowid',(job_id,)).fetchall()
        if not targets: raise HTTPException(400,'재점검할 대상이 없습니다')
        new=c.execute("INSERT INTO jobs(status,created_at,rerun_of,scope) VALUES('queued',?,?,?)",(now(),job_id,scope)).lastrowid
        c.executemany('INSERT INTO job_targets(job_id,printer_id,ip,brand) VALUES(?,?,?,?)',[(new,t['printer_id'],t['ip'],t['brand']) for t in targets])
        job_log(new, f'점검 #{job_id}의 {"문제 장비" if scope=="issues" else "전체 장비"} {len(targets)}대 재점검을 등록했습니다.', conn=c)
    return RedirectResponse(f'/jobs/{new}',303)

def log_entries(c, job_id, after=0, limit=500):
    return [dict(id=r['id'],ts=display_time(r['ts'],True)[11:],level=r['level'],message=r['message'])
            for r in c.execute('SELECT * FROM job_logs WHERE job_id=? AND id>? ORDER BY id LIMIT ?',(job_id,after,limit))]

def log_line(entry):
    return f'<div class="log-line {esc(entry["level"])}"><time>{esc(entry["ts"])}</time><span>{esc(entry["message"])}</span></div>'

@app.get('/jobs/{job_id}/log')
def job_log_api(request:Request,job_id:int,after:int=0):
    require(request)
    with db() as c:
        job=c.execute(JOB_LIST_SQL+' WHERE j.id=?',(job_id,)).fetchone()
        if not job: raise HTTPException(404)
        entries=log_entries(c,job_id,after)
    return JSONResponse({'status':job['status'],'status_label':display_job_status(job['status']),'active':job['status'] in ACTIVE,
                         'done':job['done'],'total':job['total'],'cancel_requested':bool(job['cancel_requested']),'logs':entries},
                        headers={'Cache-Control':'no-store'})

@app.get('/jobs/{job_id}')
def job_page(request:Request,job_id:int):
    user=require(request)
    with db() as c:
        job=c.execute(JOB_LIST_SQL+' WHERE j.id=?',(job_id,)).fetchone()
        if not job: raise HTTPException(404)
        results=c.execute('SELECT * FROM results WHERE job_id=? ORDER BY id',(job_id,)).fetchall()
        previous={r['ip']:r['status'] for r in c.execute('SELECT ip,status FROM results WHERE job_id=?',(job['rerun_of'],))} if job['rerun_of'] else {}
        entries=log_entries(c,job_id,0,2000)
    active=job['status'] in ACTIVE
    compare=bool(job['rerun_of'])
    def change(r):
        before=previous.get(r['ip'])
        if before is None: return '<td>—</td>'
        if before!='양호' and r['status']=='양호': note='<span class="change fixed">조치 확인</span>'
        elif before=='양호' and r['status']!='양호': note='<span class="change worse">새 문제</span>'
        elif before==r['status']: note='<span class="change same">변화 없음</span>'
        else: note='<span class="change same">판정 변경</span>'
        return f'<td>{result_badge(before)} → {note}</td>'
    rows=''.join(f'<tr><td><a class="ip" href="/printers/{r["id"]}/edit" title="정보 수정 · 수동 판정">{esc(r["ip"])}</a></td><td><span class="tag {esc(r["brand"])}">{esc(BRAND_LABEL.get(r["brand"],r["brand"]))}</span></td><td>{result_badge(r["status"])}</td>{change(r) if compare else ""}<td class="detail" title="{esc(r["detail"])}">{esc(r["detail"])}</td><td>{display_time(r["checked_at"],True)}</td></tr>' for r in results)
    cols=6 if compare else 5
    if not rows: rows=f'<tr><td class="empty" colspan="{cols}">{"결과를 기다리는 중입니다." if active else "기록된 결과가 없습니다."}</td></tr>'
    # 조치 확인 요약
    summary=''
    if compare and results:
        fixed=sum(1 for r in results if previous.get(r['ip']) not in (None,'양호') and r['status']=='양호')
        remain=sum(1 for r in results if previous.get(r['ip']) not in (None,'양호') and r['status']!='양호')
        worse=sum(1 for r in results if previous.get(r['ip'])=='양호' and r['status']!='양호')
        summary=f'<div class="compare-strip"><div><span>조치 확인</span><strong class="good-text">{fixed}</strong></div><div><span>여전히 문제</span><strong class="bad-text">{remain}</strong></div><div><span>새 문제</span><strong class="warn-text">{worse}</strong></div><p>점검 <a href="/jobs/{job["rerun_of"]}">#{job["rerun_of"]}</a> 결과와 비교했습니다.</p></div>'
    issues=sum(1 for r in results if r['status']!='양호')
    if active:
        cancel_label='취소 요청됨' if job['cancel_requested'] else '■ &nbsp; 점검 취소'
        actions=f'<form method="post" action="/jobs/{job_id}/cancel"><button class="btn danger-solid" {"disabled" if job["cancel_requested"] else ""}>{cancel_label}</button></form>'
    else:
        actions='<div class="actions">'
        if issues: actions+=f'<form method="post" action="/jobs/{job_id}/rerun"><input type="hidden" name="scope" value="issues"><button class="btn secondary" title="양호가 아닌 장비만 다시 점검합니다">↻ &nbsp; 문제 장비 {issues}대 재점검</button></form>'
        actions+=f'<form method="post" action="/jobs/{job_id}/rerun"><input type="hidden" name="scope" value="all"><button class="btn">↻ &nbsp; 전체 재점검</button></form></div>'
    error=f'<div class="alert {"warn" if job["status"]=="cancelled" else "error"}"><strong>{display_job_status(job["status"])}</strong> {esc(job["error"])}</div>' if job['error'] and not active else ''
    progress_pct=round(job['done']/job['total']*100) if job['total'] else 0
    meta=f'''<div class="job-meta">
      <div><span>상태</span>{status_badge(job["status"])}</div>
      <div><span>구분</span><strong>{job_scope(job)}</strong></div>
      <div><span>진행</span><strong data-job-progress>{job["done"]} / {job["total"]}대</strong></div>
      <div><span>요청 시각</span><strong>{display_time(job["created_at"],True)}</strong></div>
      <div><span>종료 시각</span><strong>{display_time(job["finished_at"],True) if job["finished_at"] else "—"}</strong></div>
      <div><span>소요 시간</span><strong>{display_duration(job["started_at"],job["finished_at"]) if job["started_at"] else "—"}</strong></div>
    </div><div class="progress"><span data-job-bar style="width:{progress_pct}%"></span></div>'''
    logs=''.join(log_line(e) for e in entries) or '<div class="log-empty">아직 로그가 없습니다.</div>'
    last_id=entries[-1]['id'] if entries else 0
    log_card=f'<section class="card"><div class="card-head"><div><h2>실시간 로그</h2><p class="card-subtitle">{"2초마다 자동으로 이어 받습니다." if active else "점검 중 기록된 로그입니다."}</p></div><span class="live {"on" if active else ""}">{"● LIVE" if active else "종료"}</span></div><div class="log-view" id="job-log" data-job-id="{job_id}" data-after="{last_id}" data-active="{1 if active else 0}">{logs}</div></section>'
    result_card=f'<section class="card"><div class="card-head"><h2>점검 결과</h2><span class="card-note">{len(results)}건 · 시각은 KST</span></div><div class="table-wrap"><table><thead><tr><th class="w-ip">IP</th><th class="w-brand">제조사</th><th class="w-verdict">결과</th>{"<th>이전 판정 → 변화</th>" if compare else ""}<th class="detail">근거</th><th class="w-time">점검 시각</th></tr></thead><tbody>{rows}</tbody></table></div></section>'
    head=page_heading('Scan details',f'점검 #{job_id}','',actions).replace('<p class="subtitle"></p>','<p class="subtitle"><a href="/history">← 점검 이력</a></p>')
    script=f'<script src="/job.js?v={ASSET_VERSION}" defer></script>' if active else ''
    body=head+error+f'<section class="card">{meta}</section>'+summary+log_card+result_card+script
    return layout(f'점검 #{job_id}',body,active='history',user=user)

# ---------------------------------------------------------------------------
# 점검 현황: 프린터별 최신 판정, 정보 수정, 수동 판정, CSV/Excel 내보내기
# ---------------------------------------------------------------------------
VERDICTS = ('양호', '불량', '확인 필요')
VERDICT_KEY = {'양호': 'good', '불량': 'bad', '확인 필요': 'check', '미점검': 'none'}
VERDICT_CLASS = {'양호': 'good', '불량': 'bad', '확인 필요': 'warn', '미점검': 'muted'}
AUTO_VERDICT = {'양호': '양호', '취약 의심': '불량', '확인 필요': '확인 필요', '접속 오류': '확인 필요'}

STATUS_SQL = '''SELECT p.*, r.job_id, r.status AS auto_status, r.detail, r.checked_at
    FROM printers p LEFT JOIN results r ON r.id=(SELECT max(id) FROM results WHERE printer_id=p.id)'''

def effective_verdict(row):
    """최종 판정, 판정 출처('수동'/'자동'/''), 수동 판정이 이후 재점검으로 대체됐는지 여부."""
    auto = AUTO_VERDICT.get(row['auto_status'], '확인 필요') if row['auto_status'] else '미점검'
    manual = row['manual_verdict']
    if manual in VERDICTS:
        checked, manual_at = parse_time(row['checked_at']), parse_time(row['manual_at'])
        # 수동 판정 뒤에 새 점검 결과가 나오면 새 결과를 따른다 (조치 후 재점검 반영).
        if checked and manual_at and checked > manual_at:
            return auto, '자동', True
        return manual, '수동', False
    return auto, ('자동' if row['auto_status'] else ''), False

def verdict_badge(value, source=''):
    mark = ' <small>수동</small>' if source == '수동' else ''
    return f'<span class="result {VERDICT_CLASS.get(value, "muted")}">{esc(value)}{mark}</span>'

def status_rows(c, verdict='all', brand='', q='', group=''):
    rows = []
    for row in c.execute(STATUS_SQL + ' ORDER BY p.ip').fetchall():
        final, source, superseded = effective_verdict(row)
        item = dict(row); item.update(verdict=final, source=source, superseded=superseded)
        rows.append(item)
    counts = {v: 0 for v in (*VERDICTS, '미점검')}
    for item in rows: counts[item['verdict']] = counts.get(item['verdict'], 0) + 1
    def keep(item):
        if verdict != 'all' and VERDICT_KEY.get(item['verdict']) != verdict: return False
        if brand and item['brand'] != brand: return False
        if group and (item['label'] or '') != group: return False
        if q:
            needle = q.lower()
            hay = ' '.join(str(item.get(k) or '') for k in ('ip', 'label', 'note', 'detail')).lower()
            if needle not in hay: return False
        return True
    return [item for item in rows if keep(item)], counts, len(rows)

def record_change(c, printer_id, actor, action, detail):
    c.execute('INSERT INTO printer_changes(printer_id,ts,actor,action,detail) VALUES(?,?,?,?,?)', (printer_id, now(), actor, action, detail))

def status_query(verdict, brand, q, group='', **extra):
    # verdict는 'all'이어도 남긴다. 빈 /status는 저장된 필터를 되살리므로 '전체' 타일이 동작하려면 명시해야 한다.
    params = {k: v for k, v in dict(verdict=verdict or 'all', brand=brand, q=q, group=group, **extra).items() if v and (k == 'verdict' or v != 'all')}
    return ('?' + urlencode(params)) if params else ''

STATUS_FILTER_KEYS = ('verdict', 'brand', 'q', 'group')
STATUS_FILTER_COOKIE = 'printer_audit_status_filter'

@app.get('/status')
def status_page(request: Request, verdict: str = 'all', brand: str = '', q: str = '', group: str = ''):
    user = current(request)
    if not user: return RedirectResponse('/login')
    params = request.query_params
    # 필터 없이 들어오면(메뉴, ← 점검 현황, 수정·삭제 후 복귀) 마지막으로 쓴 필터/검색 조건을 되살린다.
    if not params.get('reset') and not any(k in params for k in STATUS_FILTER_KEYS):
        saved_filter = parse_qs(request.cookies.get(STATUS_FILTER_COOKIE, ''))
        restored = {k: saved_filter[k][0] for k in STATUS_FILTER_KEYS if saved_filter.get(k)}
        if restored:
            extra = {k: v for k, v in params.items() if k not in STATUS_FILTER_KEYS}
            return RedirectResponse('/status?' + urlencode({**restored, **extra}), 303)
    if verdict not in ('all', *VERDICT_KEY.values()): verdict = 'all'
    if brand not in BRAND_LABEL: brand = ''
    q = q.strip()[:100]
    with db() as c:
        groups = [r[0] for r in c.execute("SELECT DISTINCT label FROM printers WHERE coalesce(label,'')!='' ORDER BY label")]
        if group not in groups: group = ''
        rows, counts, total = status_rows(c, verdict, brand, q, group)
    tiles = [('all', '전체', total, ''), ('good', '양호', counts['양호'], 'green'), ('bad', '불량', counts['불량'], 'red'),
             ('check', '확인 필요', counts['확인 필요'], 'amber'), ('none', '미점검', counts['미점검'], 'gray')]
    stats = '<div class="stats five">' + ''.join(
        f'<a class="stat filter {"selected" if verdict == key else ""}" href="/status{status_query(key, brand, q, group)}"><div class="label"><span class="dot {dot}"></span>{label}</div><div class="value">{n}</div></a>'
        for key, label, n, dot in tiles) + '</div>'
    brand_opts = '<option value="">전체 제조사</option>' + ''.join(f'<option value="{k}" {"selected" if brand == k else ""}>{v}</option>' for k, v in BRAND_LABEL.items())
    verdict_opts = ''.join(f'<option value="{k}" {"selected" if verdict == k else ""}>{v}</option>' for k, v in [('all', '전체 판정'), ('good', '양호'), ('bad', '불량'), ('check', '확인 필요'), ('none', '미점검')])
    group_opts = '<option value="">전체 그룹/위치</option>' + ''.join(f'<option value="{esc(g)}" {"selected" if group == g else ""}>{esc(g)}</option>' for g in groups)
    filters = f'''<form class="filters" method="get" action="/status">
      <select name="verdict">{verdict_opts}</select><select name="brand">{brand_opts}</select><select name="group">{group_opts}</select>
      <input name="q" value="{esc(q)}" placeholder="IP, 위치, 비고 검색"><button class="btn secondary">검색</button>
      {'<a class="btn ghost" href="/status?reset=1">초기화</a>' if (verdict != 'all' or brand or q or group) else ''}</form>'''
    def row_html(r):
        checked = f'<a href="/jobs/{r["job_id"]}">{display_time(r["checked_at"])}</a>' if r['checked_at'] else '—'
        auto = result_badge(r['auto_status']) if r['auto_status'] else '<span class="muted-text">—</span>'
        if r['source'] == '수동':
            who = f'{r["manual_by"] or ""} · {display_time(r["manual_at"])}' + (f' · {r["manual_reason"]}' if r['manual_reason'] else '')
        elif r['superseded']:
            who = '수동 판정 이후 재점검 결과 반영'
        else: who = '—'
        return (f'<tr><td class="check"><input type="checkbox" name="printer_id" value="{r["id"]}" form="rescan-form" aria-label="{esc(r["ip"])} 선택" data-verdict="{VERDICT_KEY[r["verdict"]]}"></td><td><a class="ip" href="/printers/{r["id"]}/edit" title="정보 수정 · 수동 판정">{esc(r["ip"])}</a></td><td><span class="tag {esc(r["brand"])}">{esc(BRAND_LABEL.get(r["brand"], r["brand"]))}</span></td>'
                f'<td title="{esc(r["label"])}">{esc(r["label"]) or "—"}</td><td>{verdict_badge(r["verdict"], r["source"])}</td><td>{auto}</td>'
                f'<td class="detail" title="{esc(r["detail"])}">{esc(r["detail"]) or "—"}</td><td>{checked}</td><td class="small" title="{esc(who) if who != "—" else ""}">{esc(who)}</td>'
                f'<td class="small" title="{esc(r["note"])}">{esc(r["note"]) or "—"}</td></tr>')
    body_rows = ''.join(row_html(r) for r in rows) or f'<tr><td colspan="10" class="empty">{"조건에 맞는 프린터가 없습니다." if total else "등록된 프린터가 없습니다."}</td></tr>'
    qs = status_query(verdict, brand, q, group)
    rescan_bar = ('<form id="rescan-form" class="rescan-bar" method="post" action="/jobs/selected">'
                  '<span class="muted-text" data-selected-count>선택한 프린터 0대</span>'
                  '<button type="button" class="btn ghost" data-select="issues">불량·확인 필요 선택</button>'
                  '<button class="btn danger-outline" data-delete formaction="/printers/delete" disabled>✕ &nbsp; 선택한 프린터 삭제</button>'
                  '<button class="btn" data-rescan disabled>↻ &nbsp; 선택한 프린터 재점검</button></form>') if rows else ''
    exports = f'<div class="actions"><a class="btn secondary" href="/status/export.csv{qs}">⇩ &nbsp; CSV</a><a class="btn" href="/status/export.xlsx{qs}">⇩ &nbsp; Excel</a></div>'
    saved = '<div class="alert ok">저장했습니다.</div>' if request.query_params.get('saved') else ''
    deleted = request.query_params.get('deleted', '')
    if deleted.isdigit(): saved += f'<div class="alert ok">프린터 {deleted}대를 삭제했습니다. 지난 점검 기록은 점검 이력에 남아 있습니다.</div>'
    table = (f'<section class="card"><div class="card-head"><div><h2>프린터별 최신 판정</h2><p class="card-subtitle">각 프린터의 가장 최근 점검 결과 기준입니다. IP를 누르면 정보 수정·수동 판정 화면으로 이동합니다. 체크박스로 골라 재점검하거나 삭제할 수 있습니다.</p></div><span class="card-note">{len(rows)} / {total}대</span></div>'
             f'{filters}{rescan_bar}<div class="table-wrap"><table><thead><tr><th class="check"><input type="checkbox" id="select-all" aria-label="전체 선택"></th><th class="w-ip">IP</th><th class="w-brand">제조사</th><th class="w-mid">그룹/위치</th><th class="w-verdict">판정</th><th class="w-verdict">자동 결과</th><th class="detail">근거</th><th class="w-time">마지막 점검 (KST)</th><th class="w-mid">수동 판정</th><th class="w-mid">비고</th></tr></thead><tbody>{body_rows}</tbody></table></div></section>')
    body = page_heading('Status', '점검 현황', '지금까지 점검한 프린터의 양호/불량 판정을 한눈에 확인하고 내보내세요.', exports) + saved + stats + table + '<script src="/status.js" defer></script>'
    response = layout('점검 현황', body, active='status', user=user)
    filter_qs = status_query(verdict, brand, q, group).lstrip('?')
    if filter_qs:
        response.set_cookie(STATUS_FILTER_COOKIE, filter_qs, path='/status', httponly=True, samesite='lax', secure=os.getenv('COOKIE_SECURE','0')=='1', max_age=28800)
    else:
        response.delete_cookie(STATUS_FILTER_COOKIE, path='/status')
    return response

EXPORT_HEADERS = ['IP', '제조사', '그룹/위치', '비고', '판정', '판정 구분', '자동 결과', '근거', '마지막 점검 시각(KST)', '점검 작업', '수동 판정자', '수동 판정 시각(KST)', '수동 판정 사유']

def export_rows(verdict, brand, q, group=''):
    if verdict not in ('all', *VERDICT_KEY.values()): verdict = 'all'
    if brand not in BRAND_LABEL: brand = ''
    with db() as c:
        rows, _, _ = status_rows(c, verdict, brand, q.strip()[:100], group)
    def t(v): return display_time(v, True) if v else ''
    out = []
    for r in rows:
        manual = r['source'] == '수동'
        out.append([r['ip'], BRAND_LABEL.get(r['brand'], r['brand']), r['label'] or '', r['note'] or '', r['verdict'],
                    r['source'] + (' (수동 판정 이후 재점검)' if r['superseded'] else ''), r['auto_status'] or '', r['detail'] or '',
                    t(r['checked_at']), f'#{r["job_id"]}' if r['job_id'] else '',
                    (r['manual_by'] or '') if manual else '', t(r['manual_at']) if manual else '', (r['manual_reason'] or '') if manual else ''])
    return out

def safe_cell(value):
    # 스프레드시트 수식 주입 방지
    value = str(value)
    return "'" + value if value[:1] in ('=', '+', '-', '@', '\t', '\r') else value

def export_name(ext):
    return f'printer-status-{datetime.now(KST).strftime("%Y%m%d-%H%M")}.{ext}'

@app.get('/status/export.csv')
def export_csv(request: Request, verdict: str = 'all', brand: str = '', q: str = '', group: str = ''):
    require(request)
    import csv, io
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(EXPORT_HEADERS)
    for row in export_rows(verdict, brand, q, group): writer.writerow([safe_cell(v) for v in row])
    # Excel에서 한글이 깨지지 않도록 UTF-8 BOM을 붙인다.
    data = ('﻿' + buf.getvalue()).encode('utf-8')
    from fastapi.responses import Response
    return Response(data, media_type='text/csv; charset=utf-8', headers={'Content-Disposition': f'attachment; filename="{export_name("csv")}"', 'Cache-Control': 'no-store'})

@app.get('/status/export.xlsx')
def export_xlsx(request: Request, verdict: str = 'all', brand: str = '', q: str = '', group: str = ''):
    require(request)
    import io
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    wb = Workbook(); ws = wb.active; ws.title = '점검 현황'
    ws.append(EXPORT_HEADERS)
    for cell in ws[1]:
        cell.font = Font(bold=True, color='FFFFFF'); cell.fill = PatternFill('solid', fgColor='2D63D9'); cell.alignment = Alignment(vertical='center')
    fills = {'양호': 'E5F7F0', '불량': 'FDECEC', '확인 필요': 'FFF4E0', '미점검': 'EEF1F6'}
    for row in export_rows(verdict, brand, q, group):
        ws.append([safe_cell(v) for v in row])
        ws.cell(ws.max_row, 5).fill = PatternFill('solid', fgColor=fills.get(row[4], 'FFFFFF'))
    widths = [16, 12, 18, 24, 10, 22, 12, 50, 20, 10, 14, 20, 30]
    for i, w in enumerate(widths, 1): ws.column_dimensions[ws.cell(1, i).column_letter].width = w
    ws.freeze_panes = 'A2'; ws.auto_filter.ref = ws.dimensions
    buf = io.BytesIO(); wb.save(buf)
    from fastapi.responses import Response
    return Response(buf.getvalue(), media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', headers={'Content-Disposition': f'attachment; filename="{export_name("xlsx")}"', 'Cache-Control': 'no-store'})

@app.get('/printers/{printer_id}/edit')
def edit_printer_page(request: Request, printer_id: int):
    user = current(request)
    if not user: return RedirectResponse('/login')
    with db() as c:
        row = c.execute(STATUS_SQL + ' WHERE p.id=?', (printer_id,)).fetchone()
        if not row: raise HTTPException(404, '프린터를 찾을 수 없습니다')
        history = c.execute('SELECT * FROM results WHERE printer_id=? ORDER BY id DESC LIMIT 10', (printer_id,)).fetchall()
        changes = c.execute('SELECT * FROM printer_changes WHERE printer_id=? ORDER BY id DESC LIMIT 30', (printer_id,)).fetchall()
    final, source, superseded = effective_verdict(row)
    brand_opts = ''.join(f'<option value="{k}" {"selected" if row["brand"] == k else ""}>{v}</option>' for k, v in BRAND_LABEL.items())
    current_manual = row['manual_verdict'] if row['manual_verdict'] in VERDICTS and not superseded else ''
    verdict_opts = f'<option value="" {"selected" if not current_manual else ""}>자동 판정 사용</option>' + ''.join(
        f'<option value="{v}" {"selected" if current_manual == v else ""}>{v}</option>' for v in VERDICTS)
    saved = '<div class="alert ok">저장했습니다. <a href="/status">점검 현황으로 돌아가기 →</a></div>' if request.query_params.get('saved') else ''
    error = {'ip': '올바른 IPv4 주소를 입력하세요.', 'dup': '같은 IP의 프린터가 이미 등록되어 있습니다.'}.get(request.query_params.get('error', ''), '')
    error = f'<div class="alert error">{error}</div>' if error else ''
    auto = result_badge(row['auto_status']) if row['auto_status'] else '미점검'
    info_form = f'''<section class="card"><div class="card-head"><h2>프린터 정보</h2><span class="card-note">오기입 수정</span></div>
      <form method="post" action="/printers/{printer_id}/edit"><div class="form-row">
      <div class="field"><label>IP 주소</label><input name="ip" value="{esc(row["ip"])}" required></div>
      <div class="field"><label>제조사</label><select name="brand">{brand_opts}</select></div></div>
      <div class="form-row"><div class="field"><label>그룹 또는 위치</label><input name="label" value="{esc(row["label"])}" maxlength="100"></div>
      <div class="field"><label>비고</label><input name="note" value="{esc(row["note"])}" maxlength="200" placeholder="예: 모델명, 담당자"></div></div>
      <p class="hint">IP나 제조사를 바꾸면 다음 점검부터 새 값으로 점검합니다. 기존 점검 기록은 그대로 남습니다.</p>
      <button class="btn">정보 저장</button></form></section>'''
    verdict_form = f'''<section class="card"><div class="card-head"><h2>점검 결과 수동 지정</h2><span class="card-note">현재 판정 {verdict_badge(final, source)}</span></div>
      <p class="hint">최근 자동 결과: {auto} {("· " + display_time(row["checked_at"])) if row["checked_at"] else ""}</p>
      <form method="post" action="/printers/{printer_id}/verdict"><div class="form-row">
      <div class="field"><label>판정</label><select name="verdict">{verdict_opts}</select></div>
      <div class="field"><label>사유</label><input name="reason" maxlength="200" placeholder="예: 현장 확인 결과 비밀번호 변경됨" value="{esc(row["manual_reason"]) if current_manual else ""}"></div></div>
      <p class="hint">수동 판정은 판정자와 시각이 기록됩니다. 이후 이 프린터를 다시 점검하면 새 점검 결과가 우선합니다.</p>
      <button class="btn">판정 저장</button></form></section>'''
    result_rows = ''.join(f'<tr><td><a href="/jobs/{r["job_id"]}">#{r["job_id"]}</a></td><td>{result_badge(r["status"])}</td><td class="detail" title="{esc(r["detail"])}">{esc(r["detail"])}</td><td>{display_time(r["checked_at"], True)}</td></tr>' for r in history) or '<tr><td colspan="4" class="empty">점검 기록이 없습니다.</td></tr>'
    change_rows = ''.join(f'<tr><td>{display_time(ch["ts"], True)}</td><td>{esc(ch["actor"])}</td><td>{esc(ch["action"])}</td><td class="detail" title="{esc(ch["detail"])}">{esc(ch["detail"])}</td></tr>' for ch in changes) or '<tr><td colspan="4" class="empty">변경 기록이 없습니다.</td></tr>'
    history_card = f'<section class="card"><div class="card-head"><h2>최근 점검 기록</h2><span class="card-note">최근 10건</span></div><div class="table-wrap"><table><thead><tr><th class="w-job">작업</th><th class="w-verdict">결과</th><th class="detail">근거</th><th class="w-time">점검 시각 (KST)</th></tr></thead><tbody>{result_rows}</tbody></table></div></section>'
    change_card = f'<section class="card"><div class="card-head"><h2>변경 기록</h2><span class="card-note">정보 수정 · 수동 판정</span></div><div class="table-wrap"><table><thead><tr><th class="w-time">시각 (KST)</th><th>변경자</th><th>구분</th><th class="detail">내용</th></tr></thead><tbody>{change_rows}</tbody></table></div></section>'
    subtitle = ' · '.join(x for x in (BRAND_LABEL.get(row['brand'], row['brand']), row['label'] or '') if x)
    back = '<a class="btn secondary back-btn" href="/status">← &nbsp;점검 현황으로 돌아가기</a>'
    head = page_heading('Printer', row['ip'], subtitle, back)
    delete_card = f'<section class="card danger-zone"><div class="card-head"><div><h2>프린터 삭제</h2><p class="card-subtitle">목록에서 제거합니다. 지난 점검 기록은 점검 이력에 남습니다.</p></div><form method="post" action="/printers/{printer_id}/delete"><button class="btn danger">삭제</button></form></div></section>'
    body = head + saved + error + '<div class="grid">' + info_form + verdict_form + '</div>' + history_card + change_card + delete_card
    return layout(f'{row["ip"]} 수정', body, active='status', user=user)

@app.post('/printers/{printer_id}/edit')
def edit_printer(request: Request, printer_id: int, ip: str = Form(), brand: str = Form(), label: str = Form(''), note: str = Form('')):
    user = require(request)
    if brand not in BRAND_LABEL: raise HTTPException(400, '제조사 오류')
    ip = ip.strip()
    try:
        if ipaddress.ip_address(ip).version != 4: raise ValueError()
    except ValueError:
        return RedirectResponse(f'/printers/{printer_id}/edit?error=ip', 303)
    label, note = label.strip()[:100], note.strip()[:200]
    with db() as c:
        old = c.execute('SELECT * FROM printers WHERE id=?', (printer_id,)).fetchone()
        if not old: raise HTTPException(404)
        if c.execute('SELECT 1 FROM printers WHERE ip=? AND id!=?', (ip, printer_id)).fetchone():
            return RedirectResponse(f'/printers/{printer_id}/edit?error=dup', 303)
        names = {'ip': 'IP', 'brand': '제조사', 'label': '그룹/위치', 'note': '비고'}
        new = {'ip': ip, 'brand': brand, 'label': label, 'note': note}
        def show(k, v): return BRAND_LABEL.get(v, v) if k == 'brand' else (v or '(없음)')
        diffs = [f'{names[k]}: {show(k, old[k] or "")} → {show(k, v)}' for k, v in new.items() if (old[k] or '') != v]
        if diffs:
            actor = user_name(user)
            c.execute('UPDATE printers SET ip=?,brand=?,label=?,note=?,updated_by=?,updated_at=? WHERE id=?', (ip, brand, label, note, actor, now(), printer_id))
            record_change(c, printer_id, actor, '정보 수정', ', '.join(diffs))
    return RedirectResponse(f'/printers/{printer_id}/edit?saved=1', 303)

@app.post('/printers/{printer_id}/verdict')
def set_verdict(request: Request, printer_id: int, verdict: str = Form(''), reason: str = Form('')):
    user = require(request)
    if verdict and verdict not in VERDICTS: raise HTTPException(400, '판정 값 오류')
    reason = reason.strip()[:200]
    actor = user_name(user)
    with db() as c:
        old = c.execute('SELECT manual_verdict FROM printers WHERE id=?', (printer_id,)).fetchone()
        if not old: raise HTTPException(404)
        if verdict:
            c.execute('UPDATE printers SET manual_verdict=?,manual_reason=?,manual_by=?,manual_at=? WHERE id=?', (verdict, reason, actor, now(), printer_id))
            record_change(c, printer_id, actor, '수동 판정', f'{verdict}' + (f' · 사유: {reason}' if reason else ''))
        elif old['manual_verdict']:
            c.execute('UPDATE printers SET manual_verdict=NULL,manual_reason=NULL,manual_by=NULL,manual_at=NULL WHERE id=?', (printer_id,))
            record_change(c, printer_id, actor, '수동 판정 해제', '자동 판정으로 되돌림' + (f' · 사유: {reason}' if reason else ''))
    return RedirectResponse(f'/printers/{printer_id}/edit?saved=1', 303)

@app.post('/jobs/selected')
async def create_selected_job(request: Request):
    require(request)
    form = await request.form()
    try: ids = sorted({int(v) for v in form.getlist('printer_id')})
    except ValueError: raise HTTPException(400, '선택 값 오류')
    if not ids: raise HTTPException(400, '재점검할 프린터를 선택하세요')
    if len(ids) > 1000: raise HTTPException(400, '한 번에 1000대까지 선택할 수 있습니다')
    with db() as c:
        marks = ','.join('?' * len(ids))
        targets = c.execute(f'SELECT id,ip,brand FROM printers WHERE id IN ({marks}) ORDER BY ip', ids).fetchall()
        if not targets: raise HTTPException(400, '선택한 프린터를 찾을 수 없습니다')
        job = c.execute("INSERT INTO jobs(status,created_at,scope) VALUES('queued',?,'selected')", (now(),)).lastrowid
        c.executemany('INSERT INTO job_targets(job_id,printer_id,ip,brand) VALUES(?,?,?,?)', [(job, t['id'], t['ip'], t['brand']) for t in targets])
        job_log(job, f'점검 현황에서 선택한 프린터 {len(targets)}대 재점검을 등록했습니다.', conn=c)
    return RedirectResponse(f'/jobs/{job}', 303)

@app.post('/printers/delete')
async def delete_selected_printers(request: Request):
    user = require(request)
    form = await request.form()
    try: ids = sorted({int(v) for v in form.getlist('printer_id')})
    except ValueError: raise HTTPException(400, '선택 값 오류')
    if not ids: raise HTTPException(400, '삭제할 프린터를 선택하세요')
    with db() as c:
        marks = ','.join('?' * len(ids))
        rows = c.execute(f'SELECT id, ip FROM printers WHERE id IN ({marks})', ids).fetchall()
        for row in rows:
            record_change(c, row['id'], user_name(user), '삭제', f'{row["ip"]} 삭제')
        c.execute(f'DELETE FROM printers WHERE id IN ({marks})', ids)
    return RedirectResponse(f'/status?deleted={len(rows)}', 303)
