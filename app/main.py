import asyncio, base64, hashlib, hmac, ipaddress, json, os, re, secrets, socket, sqlite3, time
from contextlib import asynccontextmanager
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .collector import init_collector_db, validate_feed_url, collect_all, parse_m3u

STATIC_DIR=Path(__file__).parent / "static"
DB_PATH=os.getenv("DATABASE_PATH","/data/hkmtv.db")
ADMIN_TOKEN=os.getenv("ADMIN_TOKEN","change-this-token")
APP_VERSION=os.getenv("APP_VERSION","dev")
BUILD_SHA=os.getenv("BUILD_SHA",APP_VERSION)
TIMEOUT=float(os.getenv("REQUEST_TIMEOUT_SECONDS","12"))
DEFAULT_STREAM_USER_AGENT=os.getenv("DEFAULT_STREAM_USER_AGENT","okhttp/3.12.13").strip()
def bounded_env_int(name,default,minimum,maximum):
    try: value=int(os.getenv(name,str(default)))
    except (TypeError,ValueError): value=default
    return max(minimum,min(maximum,value))
def bounded_env_float(name,default,minimum,maximum):
    try: value=float(os.getenv(name,str(default)))
    except (TypeError,ValueError): value=default
    return max(minimum,min(maximum,value))
MAX_BYTES=bounded_env_int("PROXY_PLAYLIST_MAX_BYTES",2*1024*1024,64*1024,16*1024*1024)
PROXY_CONCURRENCY_LIMIT=bounded_env_int("PROXY_CONCURRENCY_LIMIT",20,1,100)
PROXY_ACQUIRE_TIMEOUT_SECONDS=bounded_env_float("PROXY_ACQUIRE_TIMEOUT_SECONDS",10,1,60)
PROXY_PLAYLIST_CACHE_TTL_SECONDS=bounded_env_float("PROXY_PLAYLIST_CACHE_TTL_SECONDS",3,0,10)
MAX_ALLOWED_HOSTS_PER_SOURCE=bounded_env_int("MAX_ALLOWED_HOSTS_PER_SOURCE",32,1,256)
PROXY_STREAM_SEMAPHORE=asyncio.Semaphore(PROXY_CONCURRENCY_LIMIT)
_PROXY_PLAYLIST_CACHE={}
PROXY_URL_TTL_SECONDS=24*60*60
_PROXY_SIGNING_KEY_CACHE={}
REGIONS={"中国大陆","香港","澳门","台湾"}

def db():
    c=sqlite3.connect(DB_PATH,timeout=5.0)
    c.execute("PRAGMA busy_timeout=5000")
    c.row_factory=sqlite3.Row
    return c
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".",exist_ok=True)
    with db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("""CREATE TABLE IF NOT EXISTS sources(
        id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,region TEXT NOT NULL,url TEXT NOT NULL,
        logo TEXT DEFAULT '',user_agent TEXT DEFAULT '',referer TEXT DEFAULT '',allowed_hosts TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,status TEXT NOT NULL DEFAULT '未检测',status_code INTEGER,
        latency_ms INTEGER,resolution TEXT DEFAULT '',last_check TEXT DEFAULT '',last_error TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        failure_count INTEGER NOT NULL DEFAULT 0, auto_disabled INTEGER NOT NULL DEFAULT 0)""")
        cols={r[1] for r in c.execute("PRAGMA table_info(sources)").fetchall()}
        if "failure_count" not in cols: c.execute("ALTER TABLE sources ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0")
        if "auto_disabled" not in cols: c.execute("ALTER TABLE sources ADD COLUMN auto_disabled INTEGER NOT NULL DEFAULT 0")
        c.execute("""CREATE TABLE IF NOT EXISTS probe_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL,
            checked_at REAL NOT NULL, success INTEGER NOT NULL,
            status TEXT NOT NULL, latency_ms INTEGER NOT NULL DEFAULT 0,
            error TEXT NOT NULL DEFAULT '')""")
        # Repair legacy duplicate URLs before enforcing uniqueness; retain the oldest row
        # and move its probe history to that surviving source record.
        c.execute("""UPDATE probe_history SET source_id=(
            SELECT MIN(s2.id) FROM sources s1 JOIN sources s2 ON s1.url=s2.url
            WHERE s1.id=probe_history.source_id
        ) WHERE source_id IN (SELECT id FROM sources WHERE id NOT IN (
            SELECT MIN(id) FROM sources GROUP BY url
        ))""")
        c.execute("DELETE FROM sources WHERE id NOT IN (SELECT MIN(id) FROM sources GROUP BY url)")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_sources_url_unique ON sources(url)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_probe_history_source_time ON probe_history(source_id,checked_at)")
        c.execute("""CREATE TABLE IF NOT EXISTS admin_audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,
            client_ip TEXT NOT NULL,method TEXT NOT NULL,path TEXT NOT NULL,
            outcome TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit(created_at)")
        c.execute("DELETE FROM probe_history WHERE checked_at < ?",(time.time()-90*86400,))

def public_ip_check(host):
    try:
        ip=ipaddress.ip_address(host)
        if not ip.is_global: raise ValueError("禁止访问非公网 IP")
        return
    except ValueError as e:
        if "禁止访问" in str(e): raise
    try: records=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
    except socket.gaierror: raise ValueError("域名解析失败")
    ips={x[4][0] for x in records}
    if not ips: raise ValueError("域名没有可用地址")
    if any(not ipaddress.ip_address(x).is_global for x in ips):
        raise ValueError("域名解析到非公网地址，已拦截")

def allow_public_host(host,hosts):
    normalized=(host or "").lower().rstrip(".")
    if not normalized or normalized in hosts:
        return normalized
    if len(hosts)>=MAX_ALLOWED_HOSTS_PER_SOURCE:
        raise ValueError("频道允许的动态域名数量已达上限")
    public_ip_check(normalized)
    hosts.add(normalized)
    return normalized

def validate_url(url,hosts):
    p=urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password:
        raise ValueError("只允许不含账号密码的 HTTP/HTTPS 地址")
    host=p.hostname.lower().rstrip(".")
    if host not in hosts: raise ValueError("目标域名不在频道允许域名列表中")
    public_ip_check(host)
    return url

def host_set(url,extra=""):
    host=(urlparse(url).hostname or "").lower().rstrip(".")
    hosts={host} if host else set()
    hosts.update(x.strip().lower().rstrip(".") for x in re.split(r"[,，\s]+",extra or "") if x.strip())
    if len(hosts)>MAX_ALLOWED_HOSTS_PER_SOURCE:
        raise ValueError("频道允许的域名数量不能超过"+str(MAX_ALLOWED_HOSTS_PER_SOURCE))
    return sorted(hosts)

ADMIN_AUTH_FAILURE_LIMIT=5
ADMIN_AUTH_WINDOW_SECONDS=300
ADMIN_AUTH_BLOCK_SECONDS=300
_ADMIN_AUTH_FAILURES={}

def audit_admin_request(request,outcome):
    if request is None:
        return
    try:
        client_ip=request.client.host if request.client else "unknown"
        with db() as c:
            c.execute(
                "INSERT INTO admin_audit(created_at,client_ip,method,path,outcome) VALUES(?,?,?,?,?)",
                (now(),client_ip,request.method,request.url.path,outcome),
            )
            if c.execute("SELECT last_insert_rowid()").fetchone()[0] % 100 == 0:
                c.execute("DELETE FROM admin_audit WHERE id NOT IN (SELECT id FROM admin_audit ORDER BY id DESC LIMIT 10000)")
    except sqlite3.Error:
        pass

def admin(authorization,x_admin_token,request=None):
    client_ip=request.client.host if request and request.client else "unknown"
    current=time.monotonic()
    if len(_ADMIN_AUTH_FAILURES)>2048:
        for old_ip,old_state in list(_ADMIN_AUTH_FAILURES.items()):
            if old_state["blocked_until"]<=current and current-old_state["window_start"]>ADMIN_AUTH_WINDOW_SECONDS:
                _ADMIN_AUTH_FAILURES.pop(old_ip,None)
    state=_ADMIN_AUTH_FAILURES.get(client_ip)
    if state and state["blocked_until"]>current:
        raise HTTPException(429,"管理员认证失败次数过多，请稍后重试")
    if not state or current-state["window_start"]>ADMIN_AUTH_WINDOW_SECONDS:
        state={"window_start":current,"failures":0,"blocked_until":0}
    token=x_admin_token or ""
    if authorization and authorization.lower().startswith("bearer "): token=authorization[7:].strip()
    if ADMIN_TOKEN=="change-this-token" or not ADMIN_TOKEN or not hmac.compare_digest(token,ADMIN_TOKEN):
        state["failures"]+=1
        if state["failures"]>=ADMIN_AUTH_FAILURE_LIMIT:
            state["blocked_until"]=current+ADMIN_AUTH_BLOCK_SECONDS
        _ADMIN_AUTH_FAILURES[client_ip]=state
        audit_admin_request(request,"auth_failed")
        raise HTTPException(401,"管理令牌未配置或不正确；请先设置 ADMIN_TOKEN")
    _ADMIN_AUTH_FAILURES.pop(client_ip,None)
    audit_admin_request(request,"accepted")

def row_dict(r):
    d=dict(r); d["enabled"]=bool(d["enabled"]); d["allowed_hosts"]=json.loads(d["allowed_hosts"]); return d

class FeedIn(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    url:str=Field(min_length=8,max_length=2048)
    region:str="全部"

class SourceIn(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    region:str
    url:str=Field(min_length=8,max_length=2048)
    logo:str=Field(default="",max_length=2048)
    user_agent:str=Field(default="",max_length=512)
    referer:str=Field(default="",max_length=2048)
    allowed_hosts:str=Field(default="",max_length=1000)
    enabled:bool=True

async def upstream_bytes(url,hosts,headers,limit=MAX_BYTES):
    current=url
    async with httpx.AsyncClient(timeout=TIMEOUT,follow_redirects=False,trust_env=False) as client:
        for _ in range(5):
            allow_public_url(current,hosts)
            async with client.stream("GET",current,headers=headers) as r:
                if r.status_code in (301,302,303,307,308):
                    loc=r.headers.get("location")
                    if not loc: raise ValueError("上游重定向缺少 Location")
                    current=urljoin(str(r.url),loc)
                    continue
                r.raise_for_status()
                chunks=[]
                total=0
                async for chunk in r.aiter_bytes():
                    total+=len(chunk)
                    if total>limit: raise ValueError("上游响应超过大小限制")
                    chunks.append(chunk)
                return b"".join(chunks),r.headers,str(r.url),r.status_code
    raise ValueError("上游重定向次数过多")

def get_source(sid):
    with db() as c: r=c.execute("SELECT * FROM sources WHERE id=?",(sid,)).fetchone()
    if not r: raise HTTPException(404,"频道不存在")
    return row_dict(r)
def headers_for(s):
    h={"Accept":"*/*"}
    user_agent=(s.get("user_agent") or DEFAULT_STREAM_USER_AGENT).strip()
    if user_agent: h["User-Agent"]=user_agent
    if s.get("referer"): h["Referer"]=s["referer"]
    return h
async def _fetch_playlist_child(url, hosts, headers):
    host=(urlparse(url).hostname or "").lower().rstrip(".")
    if host: allow_public_host(host,hosts)
    data,_,final_url,_=await upstream_bytes(url,hosts,headers,limit=MAX_BYTES)
    return data.decode("utf-8-sig",errors="replace"),final_url

def probe_setting(key, default):
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        row=c.execute("SELECT value FROM app_settings WHERE key=?",(key,)).fetchone()
    try: return int(row[0]) if row else default
    except Exception: return default

def set_probe_setting(key, value):
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        c.execute("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,str(value)))

def probe_config():
    return {
        "timeout_seconds": max(2,min(60,probe_setting("probe_timeout_seconds",8))),
        "retries": max(0,min(5,probe_setting("probe_retries",2))),
        "retry_delay_ms": max(0,min(5000,probe_setting("probe_retry_delay_ms",500))),
        "failure_threshold": max(1,min(20,probe_setting("failure_threshold",3))),
        "segment_samples": max(1,min(5,probe_setting("probe_segment_samples",1))),
    }

async def _probe_media_segment(url, hosts, headers):
    cfg=probe_config()
    last_error=None
    for attempt in range(cfg["retries"]+1):
        current=url
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(cfg["timeout_seconds"]),follow_redirects=False,trust_env=False) as client:
                for _ in range(5):
                    host=(urlparse(current).hostname or "").lower().rstrip(".")
                    if host: allow_public_host(host,hosts)
                    validate_url(current,hosts)
                    async with client.stream("GET",current,headers={**headers,"Range":"bytes=0-2047"}) as r:
                        if r.status_code in (301,302,303,307,308):
                            loc=r.headers.get("location")
                            if not loc: raise ValueError("媒体分片重定向缺少 Location")
                            current=urljoin(str(r.url),loc)
                            continue
                        if r.status_code in (408,429) or r.status_code>=500:
                            raise httpx.HTTPStatusError("媒体分片暂时不可用："+str(r.status_code),request=r.request,response=r)
                        r.raise_for_status()
                        first=b""
                        async for chunk in r.aiter_bytes(chunk_size=2048):
                            first=chunk[:2048]
                            break
                        if len(first)<32 or first.lstrip().lower().startswith((b"<!doctype html",b"<html")):
                            raise ValueError("媒体分片响应无效")
                        return r.status_code
                raise ValueError("媒体分片重定向次数过多")
        except (httpx.TimeoutException,httpx.NetworkError,httpx.RemoteProtocolError,httpx.HTTPStatusError) as exc:
            last_error=exc
            if attempt>=cfg["retries"]: break
            if cfg["retry_delay_ms"]: await asyncio.sleep(cfg["retry_delay_ms"]/1000)
    if last_error: raise last_error
    raise ValueError("媒体分片探测失败")

async def _probe_hls_segment(source, playlist_text, playlist_url, hosts, headers):
    # Follow one variant level, then sample a bounded number of media segments.
    # This remains a short availability check, not a continuous-playback guarantee.
    def media_uris(text, base_url):
        return [urljoin(base_url,line.strip()) for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")]

    targets=media_uris(playlist_text,playlist_url)
    if not targets:
        raise ValueError("播放清单没有媒体分片地址")
    if urlparse(targets[0]).path.lower().endswith(".m3u8"):
        child_text,child_url=await _fetch_playlist_child(targets[0],hosts,headers)
        if not child_text.lstrip().startswith("#EXTM3U"):
            raise ValueError("HLS 子清单格式无效")
        targets=media_uris(child_text,child_url)
        if not targets:
            raise ValueError("HLS 子清单没有媒体分片")

    sample_count=min(len(targets),probe_config()["segment_samples"])
    for target in targets[:sample_count]:
        host=(urlparse(target).hostname or "").lower().rstrip(".")
        if host: allow_public_host(host,hosts)
        await _probe_media_segment(target,hosts,headers)
    return "分片可访问（已抽查"+str(sample_count)+"个）"

async def check_one(sid):
    s=get_source(sid); start=time.monotonic()
    hosts=set(s["allowed_hosts"])
    try:
        data,h,final_url,status=await upstream_bytes(s["url"],hosts,headers_for(s))
        txt=data.decode("utf-8-sig",errors="replace")
        if not txt.lstrip().startswith("#EXTM3U"): raise ValueError("响应不是有效的 M3U8 播放列表")
        segment_status=await _probe_hls_segment(s,txt,final_url,hosts,headers_for(s))
        m=re.search(r"RESOLUTION=(\d+x\d+)",txt); res=m.group(1) if m else ("多码率" if "BANDWIDTH=" in txt else "")
        ms=int((time.monotonic()-start)*1000)
        with db() as c:
            c.execute("""UPDATE sources SET status='分片可访问',status_code=?,latency_ms=?,resolution=?,
                last_check=?,last_error='',failure_count=0,enabled=CASE WHEN auto_disabled=1 THEN 1 ELSE enabled END,auto_disabled=0,allowed_hosts=? WHERE id=?""",
                (status,ms,res,now(),json.dumps(sorted(hosts),ensure_ascii=False),sid))
            c.execute("INSERT INTO probe_history(source_id,checked_at,success,status,latency_ms,error) VALUES(?,?,1,'分片可访问',?,'')",
                      (sid,time.time(),ms))
        return {"id":sid,"status":"分片可访问","latency_ms":ms,"resolution":res,"segment_status":segment_status}
    except Exception as e:
        ms=int((time.monotonic()-start)*1000); msg=str(e)[:500]
        with db() as c:
            row=c.execute("SELECT failure_count,status FROM sources WHERE id=?",(sid,)).fetchone()
            failures=(row["failure_count"] if row else 0)+1
            was_verified=bool(row and row["status"] in ("分片可访问","复检失败"))
            auto_off=failures>=probe_config()["failure_threshold"]
            label="连续失败停用" if auto_off else ("复检失败" if was_verified else "检测失败")
            stored_status="连续失败停用" if auto_off else ("复检失败" if was_verified else "检测失败")
            c.execute("""UPDATE sources SET status=?,latency_ms=?,last_check=?,last_error=?,
                failure_count=?,enabled=CASE WHEN ? THEN 0 ELSE enabled END,
                auto_disabled=CASE WHEN ? THEN 1 ELSE auto_disabled END WHERE id=?""",
                (stored_status,ms,now(),msg,failures,int(auto_off),int(auto_off),sid))
            c.execute("INSERT INTO probe_history(source_id,checked_at,success,status,latency_ms,error) VALUES(?,?,0,?,?,?)",
                      (sid,time.time(),stored_status,ms,msg))
        return {"id":sid,"status":label,"failure_count":failures,"error":msg}

async def check_sources(ids, concurrency=5, progress_callback=None, cancel_event=None):
    sem=asyncio.Semaphore(concurrency)
    completed=0
    async def run(sid):
        nonlocal completed
        if cancel_event is not None and cancel_event.is_set():
            return {"id":sid,"status":"已取消"}
        async with sem:
            if cancel_event is not None and cancel_event.is_set():
                return {"id":sid,"status":"已取消"}
            result=await check_one(sid)
            completed+=1
            if progress_callback:
                progress_callback(result,completed,len(ids))
            return result
    return await asyncio.gather(*(run(sid) for sid in ids))

def enc(url): return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
def proxy_signing_key():
    configured=os.getenv("PROXY_SIGNING_KEY","").strip()
    if configured:
        return configured
    cached=_PROXY_SIGNING_KEY_CACHE.get(DB_PATH)
    if cached:
        return cached
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        row=c.execute("SELECT value FROM app_settings WHERE key='proxy_signing_key'").fetchone()
        if not row:
            generated=secrets.token_urlsafe(48)
            c.execute("INSERT OR IGNORE INTO app_settings(key,value) VALUES('proxy_signing_key',?)",(generated,))
            row=c.execute("SELECT value FROM app_settings WHERE key='proxy_signing_key'").fetchone()
    _PROXY_SIGNING_KEY_CACHE[DB_PATH]=row["value"]
    return row["value"]

def proxy_url(sid,url,playlist=False):
    exp=int(time.time())+PROXY_URL_TTL_SECONDS
    payload=str(sid)+"|"+url+"|"+str(exp)
    sig=hmac.new(proxy_signing_key().encode(),payload.encode(),hashlib.sha256).hexdigest()
    is_pl=playlist or urlparse(url).path.lower().endswith((".m3u8",".m3u"))
    return "/proxy/"+str(sid)+"?u="+enc(url)+"&sig="+sig+"&exp="+str(exp)+("&pl=1" if is_pl else "")
def allow_public_url(url,hosts):
    host=(urlparse(url).hostname or "").lower().rstrip(".")
    if host: allow_public_host(host,hosts)
    return validate_url(url,hosts)

def rewrite_playlist(txt,sid,base,hosts):
    out=[]
    for line in txt.splitlines():
        st=line.strip()
        if not st: out.append(line); continue
        if st.startswith("#"):
            def repl(m):
                raw=m.group(3)
                if raw.lower().startswith("data:"): return m.group(0)
                target=urljoin(base,raw); allow_public_url(target,hosts)
                return m.group(1)+m.group(2)+proxy_url(sid,target)+m.group(4)
            out.append(re.sub(r'(URI=)(["\'])([^"\']+)(["\'])',repl,line))
        else:
            target=urljoin(base,st); allow_public_url(target,hosts); out.append(proxy_url(sid,target))
    return "\n".join(out)+"\n"

COLLECTOR_DEFAULT_DAYS=1
collector_state={"running":False,"stage":"空闲","started_at":"","finished_at":"","last_result":None,"last_error":"","next_run":""}
collector_lock=asyncio.Lock()
probe_operation_lock=asyncio.Lock()
MAX_CHECK_RESULT_DETAILS=100
check_state={"running":False,"total":0,"completed":0,"available":0,"failed":0,"auto_disabled":0,
             "cancelled":False,"started_at":"","finished_at":"","results":[],"results_truncated":False}
check_cancel_event=None
check_task=None

async def run_check_all():
    global check_cancel_event
    event=asyncio.Event()
    check_cancel_event=event
    check_state.update(running=True,total=0,completed=0,available=0,failed=0,auto_disabled=0,
                       cancelled=False,started_at=now(),finished_at="",results=[],results_truncated=False)
    try:
        async with probe_operation_lock:
            with db() as c:
                ids=[r[0] for r in c.execute("SELECT id FROM sources WHERE enabled=1 OR auto_disabled=1").fetchall()]
            check_state["total"]=len(ids)
            def on_progress(result,completed,total):
                check_state["completed"]=completed
                check_state["results"].append(result)
                if len(check_state["results"])>MAX_CHECK_RESULT_DETAILS:
                    del check_state["results"][:-MAX_CHECK_RESULT_DETAILS]
                    check_state["results_truncated"]=True
                if result["status"]=="分片可访问": check_state["available"]+=1
                elif result["status"]=="连续失败停用": check_state["auto_disabled"]+=1
                elif result["status"] in ("检测失败","复检失败"): check_state["failed"]+=1
            await check_sources(ids,concurrency=5,progress_callback=on_progress,cancel_event=event)
    except Exception as exc:
        check_state["error"]=str(exc)[:500]
    finally:
        check_state.update(running=False,cancelled=event.is_set(),finished_at=now())
        check_cancel_event=None

def collector_interval_days():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        row=c.execute("SELECT value FROM app_settings WHERE key='collector_interval_days'").fetchone()
        if not row:
            c.execute("INSERT OR IGNORE INTO app_settings(key,value) VALUES('collector_interval_days',?)",(str(COLLECTOR_DEFAULT_DAYS),))
            return COLLECTOR_DEFAULT_DAYS
        try: return max(1,min(365,int(row[0])))
        except Exception: return COLLECTOR_DEFAULT_DAYS

def set_collector_interval_days(days):
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        c.execute("INSERT INTO app_settings(key,value) VALUES('collector_interval_days',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(days),))

def collector_next_run():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        row=c.execute("SELECT value FROM app_settings WHERE key='collector_next_run'").fetchone()
    if not row:
        return ""
    try:
        parsed=datetime.fromisoformat(row["value"])
        return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (TypeError,ValueError):
        return ""

def set_collector_next_run(value):
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        c.execute("INSERT INTO app_settings(key,value) VALUES('collector_next_run',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(value,))

async def execute_collection(mode="all"):
    if collector_lock.locked() or probe_operation_lock.locked():
        raise HTTPException(409,"收集或检测任务正在运行，请稍后查看状态")
    async with probe_operation_lock:
      async with collector_lock:
        collector_state.update(running=True,stage="准备启动",started_at=now(),last_error="")
        try:
            result=await collect_all(lambda stage: collector_state.update(stage=stage), mode=mode)
            collector_state.update(stage="第三层：检测媒体分片并清理失效频道")
            with db() as c:
                ids=[r[0] for r in c.execute("SELECT id FROM sources WHERE enabled=1 OR auto_disabled=1").fetchall()]
            checks=await check_sources(ids,concurrency=5)
            result["health_check"]={
                "total":len(checks),
                "available":sum(1 for x in checks if x["status"]=="分片可访问"),
                "failed":sum(1 for x in checks if x["status"] in ("检测失败","复检失败")),
                "auto_disabled":sum(1 for x in checks if x["status"]=="连续失败停用"),
                "errors":[x for x in checks if x.get("error")]
            }
            collector_state.update(last_result=result,last_error="")
            return result
        except Exception as exc:
            collector_state.update(last_error=str(exc)[:500])
            raise
        finally:
            next_run=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds")
            set_collector_next_run(next_run)
            collector_state.update(running=False,stage="已完成",finished_at=now(),next_run=next_run)

async def collector_scheduler():
    persisted=collector_next_run()
    if not persisted:
        persisted=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds")
        set_collector_next_run(persisted)
    collector_state["next_run"]=persisted
    while True:
        await asyncio.sleep(10)
        if collector_state["running"]: continue
        try:
            due=datetime.fromisoformat(collector_state["next_run"]).timestamp() if collector_state["next_run"] else 0
            if time.time()>=due: await execute_collection()
        except HTTPException: pass
        except Exception as exc:
            next_run=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds")
            set_collector_next_run(next_run)
            collector_state.update(last_error=str(exc)[:500],finished_at=now(),next_run=next_run)

@asynccontextmanager
async def lifespan(app):
    init_db(); init_collector_db()
    collector_interval_days()
    task=asyncio.create_task(collector_scheduler())
    try: yield
    finally:
        task.cancel()
        try: await task
        except asyncio.CancelledError: pass
app=FastAPI(title="HKMTV",version="0.1.0",lifespan=lifespan)
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")

@app.get("/health")
def health():
    database={"ok":False,"writable":False,"error":""}
    try:
        with db() as c:
            c.execute("SELECT 1").fetchone()
            c.execute("BEGIN IMMEDIATE")
            c.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            c.execute("INSERT INTO app_settings(key,value) VALUES('health_probe',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(now(),))
            c.rollback()
        database.update(ok=True,writable=True)
    except Exception as exc:
        database["error"]=str(exc)[:200]
    last_result=collector_state.get("last_result") or {}
    collector={
        "running":bool(collector_state.get("running")),
        "stage":collector_state.get("stage",""),
        "last_error":collector_state.get("last_error",""),
        "finished_at":collector_state.get("finished_at",""),
        "next_run":collector_state.get("next_run",""),
        "last_result":{
            key:last_result.get(key,0)
            for key in ("feeds","checked","available","failed","added")
            if key in last_result
        },
    }
    ok=database["ok"] and database["writable"]
    return JSONResponse(
        {"ok":ok,"service":"HKMTV","database":database,"collector":collector},
        status_code=200 if ok else 503,
    )

@app.get("/api/version")
def version():
    return {"version":APP_VERSION,"build":BUILD_SHA,"build_short":BUILD_SHA[:12]}
@app.get("/",response_class=HTMLResponse)
def home(): return HTML

@app.get("/api/admin/audit")
def get_admin_audit(limit:int=Query(default=100,ge=1,le=500),
                    authorization:str|None=Header(default=None),
                    x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        return [dict(row) for row in c.execute(
            "SELECT id,created_at,client_ip,method,path,outcome FROM admin_audit ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()]

@app.get("/api/region-rules")
def get_region_rules(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT keyword,region FROM region_keyword_rules ORDER BY priority,id"
        ).fetchall()]

@app.post("/api/region-rules")
def update_region_rules(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    rules=p.get("rules")
    if not isinstance(rules,list) or len(rules)>100:
        raise HTTPException(400,"rules 必须是最多 100 条的数组")
    normalized=[]
    seen=set()
    for item in rules:
        if not isinstance(item,dict):
            raise HTTPException(400,"每条规则必须包含 keyword 和 region")
        keyword=str(item.get("keyword","")).strip()
        region=item.get("region")
        if not keyword or len(keyword)>80 or "\n" in keyword or "\r" in keyword:
            raise HTTPException(400,"关键词不能为空、不能换行且最多 80 个字符")
        if region not in REGIONS:
            raise HTTPException(400,"规则地区必须为中国大陆、香港、澳门或台湾")
        key=keyword.casefold()
        if key in seen:
            raise HTTPException(400,"关键词不能重复："+keyword)
        seen.add(key)
        normalized.append((keyword,region,len(normalized)))
    with db() as c:
        c.execute("DELETE FROM region_keyword_rules")
        c.executemany(
            "INSERT INTO region_keyword_rules(keyword,region,priority) VALUES(?,?,?)",
            normalized,
        )
    return {"count":len(normalized),"rules":[{"keyword":k,"region":r} for k,r,_ in normalized]}

@app.get("/api/settings")
def get_settings(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    return probe_config()

@app.post("/api/settings")
def update_settings(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    bounds={"timeout_seconds":(2,60),"retries":(0,5),"retry_delay_ms":(0,5000),"failure_threshold":(1,20),"segment_samples":(1,5)}
    for key,(low,high) in bounds.items():
        if key in p:
            try: value=int(p[key])
            except Exception: raise HTTPException(400,key+" 必须是整数")
            if value<low or value>high: raise HTTPException(400,key+" 超出允许范围")
            setting_key={"timeout_seconds":"probe_timeout_seconds","retries":"probe_retries","retry_delay_ms":"probe_retry_delay_ms","segment_samples":"probe_segment_samples"}.get(key,key)
            set_probe_setting(setting_key,value)
    return probe_config()

@app.post("/api/sources/bulk-headers")
def bulk_headers(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    fields={}
    for key,limit in (("user_agent",512),("referer",2048)):
        if key in p:
            value=str(p[key] or "")
            if len(value)>limit or "\r" in value or "\n" in value:
                raise HTTPException(400,key+" 长度超限或包含非法换行")
            fields[key]=value
    if not fields: raise HTTPException(400,"至少提供 User-Agent 或 Referer")
    ids=p.get("source_ids") or []
    if ids and (not isinstance(ids,list) or any(not isinstance(x,int) or x<1 for x in ids)):
        raise HTTPException(400,"source_ids 必须为正整数数组")
    with db() as c:
        assignments=",".join(k+"=?" for k in fields)
        values=list(fields.values())
        if ids:
            marks=",".join("?" for _ in ids)
            cur=c.execute("UPDATE sources SET "+assignments+" WHERE id IN ("+marks+")",values+ids)
        else:
            cur=c.execute("UPDATE sources SET "+assignments,values)
        count=cur.rowcount
    return {"updated":count,"scope":"selected" if ids else "all"}

@app.get("/api/collector/feeds")
def list_feeds(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM collection_feeds ORDER BY id DESC").fetchall()]

@app.post("/api/collector/feeds")
def add_feed(p:FeedIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if p.region not in ("全部", *REGIONS): raise HTTPException(400,"地区必须为全部、中国大陆、香港、澳门或台湾")
    try: validate_feed_url(p.url)
    except Exception as e: raise HTTPException(400,str(e))
    try:
        with db() as c:
            cur=c.execute("INSERT INTO collection_feeds(name,url,region,created_at,source_type) VALUES(?,?,?,?, 'fixed')",(p.name,p.url,p.region,now()))
            fid=cur.lastrowid
    except sqlite3.IntegrityError: raise HTTPException(409,"这个收集来源已经存在")
    return {"id":fid,"name":p.name,"url":p.url,"region":p.region}

@app.post("/api/collector/feeds/{feed_id}/enabled")
def set_feed_enabled(feed_id:int,p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if not isinstance(p.get("enabled"),bool): raise HTTPException(400,"enabled 必须为布尔值")
    with db() as c: cur=c.execute("""UPDATE collection_feeds SET enabled=?,
        failure_count=CASE WHEN ?=1 THEN 0 ELSE failure_count END,
        auto_disabled=CASE WHEN ?=1 THEN 0 ELSE auto_disabled END,
        last_error=CASE WHEN ?=1 THEN '' ELSE last_error END WHERE id=?""",
        (int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),feed_id))
    if not cur.rowcount: raise HTTPException(404,"收集来源不存在")
    return {"id":feed_id,"enabled":p["enabled"]}

@app.delete("/api/collector/feeds/{feed_id}")
def delete_feed(feed_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c: cur=c.execute("DELETE FROM collection_feeds WHERE id=?",(feed_id,))
    if not cur.rowcount: raise HTTPException(404,"收集来源不存在")
    return {"deleted":feed_id}

@app.get("/api/collector/settings")
def get_collector_settings(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    return {"interval_days":collector_interval_days()}

@app.post("/api/collector/settings")
def update_collector_settings(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    try: days=int(p.get("interval_days",COLLECTOR_DEFAULT_DAYS))
    except Exception: raise HTTPException(400,"扫描间隔必须是整数天")
    if days<1 or days>365: raise HTTPException(400,"扫描间隔范围为 1 至 365 天")
    set_collector_interval_days(days)
    next_run=datetime.fromtimestamp(time.time()+days*86400,timezone.utc).isoformat(timespec="seconds")
    set_collector_next_run(next_run)
    collector_state["next_run"]=next_run
    return {"interval_days":days,"next_run":next_run}

@app.get("/api/collector/status")
def get_collector_status(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    return {**collector_state,"interval_days":collector_interval_days()}

@app.post("/api/collector/run")
async def run_collector(p:dict|None=None,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    mode=(p or {}).get("mode","all")
    if mode not in ("all","fixed"): raise HTTPException(400,"mode 必须为 all 或 fixed")
    return await execute_collection(mode)

@app.get("/api/collector/candidates")
def list_candidates(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM collected_candidates WHERE status='待审核' ORDER BY region,name").fetchall()]

@app.post("/api/collector/candidates/{candidate_id}/approve")
def approve_candidate(candidate_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        item=c.execute("SELECT * FROM collected_candidates WHERE id=? AND status='待审核'",(candidate_id,)).fetchone()
        if not item: raise HTTPException(404,"候选直播源不存在或已处理")
        try:
            hosts=host_set(item["url"]); validate_url(item["url"],set(hosts))
        except Exception as e: raise HTTPException(400,str(e))
        cur=c.execute("INSERT OR IGNORE INTO sources(name,region,url,logo,allowed_hosts,enabled,status,created_at) VALUES(?,?,?,?,?,1,'未检测',?)",(item["name"],item["region"],item["url"],item["logo"],json.dumps(hosts),now()))
        c.execute("UPDATE collected_candidates SET status='已导入' WHERE id=?",(candidate_id,))
        sid=cur.lastrowid if cur.rowcount else c.execute("SELECT id FROM sources WHERE url=?",(item["url"],)).fetchone()["id"]
    return get_source(sid)

@app.post("/api/collector/candidates/{candidate_id}/reject")
def reject_candidate(candidate_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c: cur=c.execute("UPDATE collected_candidates SET status='已忽略' WHERE id=? AND status='待审核'",(candidate_id,))
    if not cur.rowcount: raise HTTPException(404,"候选直播源不存在或已处理")
    return {"ignored":candidate_id}

@app.get("/api/sources/export")
def export_sources(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        rows=c.execute("""SELECT name,region,url,logo,user_agent,referer,allowed_hosts,
            enabled,status,status_code,latency_ms,resolution,last_check,last_error,
            failure_count,auto_disabled,created_at FROM sources ORDER BY region,name,id""").fetchall()
    return {"exported_at":now(),"count":len(rows),"sources":[dict(row) for row in rows]}

@app.post("/api/sources/import-m3u")
def import_m3u_text(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    content=p.get("content")
    if not isinstance(content,str) or not content.strip():
        raise HTTPException(400,"请粘贴有效的 M3U 文本")
    if len(content.encode("utf-8"))>2*1024*1024:
        raise HTTPException(413,"M3U 文本不能超过 2 MB")
    fallback_region=p.get("fallback_region","中国大陆")
    if fallback_region not in REGIONS:
        raise HTTPException(400,"默认地区不合法")
    if not content.lstrip().startswith("#EXTM3U"):
        raise HTTPException(400,"内容不是以 #EXTM3U 开头的有效播放清单")
    entries=parse_m3u(content,fallback_region=fallback_region)
    if len(entries)>5000:
        raise HTTPException(413,"单次最多导入 5000 个频道")
    added=duplicates=invalid=0
    errors=[]
    for item in entries:
        try:
            hosts=host_set(item["url"],"")
            validate_url(item["url"],set(hosts))
            with db() as c:
                cur=c.execute("""INSERT OR IGNORE INTO sources
                    (name,region,url,logo,user_agent,referer,allowed_hosts,enabled,status,created_at)
                    VALUES(?,?,?,?,?,?,?,1,'未检测',?)""",
                    (item["name"],item["region"],item["url"],item.get("logo",""),"","",
                     json.dumps(hosts,ensure_ascii=False),now()))
            if cur.rowcount: added+=1
            else: duplicates+=1
        except Exception as exc:
            invalid+=1
            if len(errors)<20:
                errors.append({"name":item.get("name",""),"reason":str(exc)[:240]})
    return {"parsed":len(entries),"added":added,"duplicates":duplicates,"invalid":invalid,"errors":errors}

@app.post("/api/sources/import-json")
def import_sources_json(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    try:
        if len(json.dumps(p,ensure_ascii=False).encode("utf-8"))>2*1024*1024:
            raise HTTPException(413,"JSON 备份不能超过 2 MB")
    except (TypeError,ValueError):
        raise HTTPException(400,"JSON 备份包含不支持的数据")
    entries=p.get("sources")
    if not isinstance(entries,list) or not entries:
        raise HTTPException(400,"JSON 中缺少 sources 频道数组")
    if len(entries)>5000:
        raise HTTPException(413,"单次最多导入 5000 个频道")
    added=duplicates=invalid=0
    errors=[]
    for item in entries:
        try:
            if not isinstance(item,dict):
                raise ValueError("频道记录必须是对象")
            name=item.get("name")
            region=item.get("region")
            url=item.get("url")
            if not isinstance(name,str) or not name.strip() or len(name)>80:
                raise ValueError("频道名称无效")
            if region not in REGIONS:
                raise ValueError("地区无效")
            if not isinstance(url,str) or not 8<=len(url)<=2048:
                raise ValueError("频道 URL 无效")
            logo=item.get("logo") or ""
            user_agent=item.get("user_agent") or ""
            referer=item.get("referer") or ""
            for field,value,limit in (("logo",logo,2048),("user_agent",user_agent,512),("referer",referer,2048)):
                if not isinstance(value,str) or len(value)>limit or "\r" in value or "\n" in value:
                    raise ValueError(field+" 长度超限或包含非法换行")
            enabled=item.get("enabled",True)
            # SQLite exports enabled as 0/1; accept those exact integers so
            # backups produced by /api/sources/export can be restored directly.
            if isinstance(enabled,int) and not isinstance(enabled,bool) and enabled in (0,1):
                enabled=bool(enabled)
            if not isinstance(enabled,bool):
                raise ValueError("enabled 必须是布尔值或 0/1")
            hosts=host_set(url,"")
            validate_url(url,set(hosts))
            with db() as c:
                cur=c.execute("""INSERT OR IGNORE INTO sources
                    (name,region,url,logo,user_agent,referer,allowed_hosts,enabled,status,created_at)
                    VALUES(?,?,?,?,?,?,?,?, '未检测',?)""",
                    (name.strip(),region,url,logo,user_agent,referer,
                     json.dumps(hosts,ensure_ascii=False),int(enabled),now()))
            if cur.rowcount: added+=1
            else: duplicates+=1
        except Exception as exc:
            invalid+=1
            if len(errors)<20:
                errors.append({"name":item.get("name","") if isinstance(item,dict) else "","reason":str(exc)[:240]})
    return {"parsed":len(entries),"added":added,"duplicates":duplicates,"invalid":invalid,"errors":errors}

@app.get("/api/sources")
def list_sources(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        rows=c.execute("""SELECT s.*,COALESCE(h.checks_7d,0) AS checks_7d,
            COALESCE(h.successes_7d,0) AS successes_7d,
            CASE WHEN COALESCE(h.checks_7d,0)>0
                 THEN ROUND(100.0*h.successes_7d/h.checks_7d,1) ELSE NULL END AS success_rate_7d
            FROM sources s LEFT JOIN (
                SELECT source_id,COUNT(*) AS checks_7d,SUM(success) AS successes_7d
                FROM probe_history WHERE checked_at>=? GROUP BY source_id
            ) h ON h.source_id=s.id ORDER BY s.region,s.name""",(time.time()-7*86400,)).fetchall()
    return [row_dict(r) for r in rows]
@app.post("/api/sources")
def add_source(p:SourceIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if p.region not in REGIONS: raise HTTPException(400,"地区必须为中国大陆、香港、澳门或台湾")
    try:
        hosts=host_set(p.url,p.allowed_hosts); validate_url(p.url,set(hosts))
    except Exception as e: raise HTTPException(400,str(e))
    try:
        with db() as c:
            cur=c.execute("INSERT OR IGNORE INTO sources(name,region,url,logo,user_agent,referer,allowed_hosts,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (p.name,p.region,p.url,p.logo,p.user_agent,p.referer,json.dumps(hosts),int(p.enabled),now()))
            sid=cur.lastrowid if cur.rowcount else c.execute("SELECT id FROM sources WHERE url=?",(p.url,)).fetchone()["id"]
    except sqlite3.IntegrityError:
        raise HTTPException(409,"这个频道 URL 已存在")
    return get_source(sid)
@app.put("/api/sources/{sid}")
def update_source(sid:int,p:SourceIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if p.region not in REGIONS: raise HTTPException(400,"地区必须为中国大陆、香港、澳门或台湾")
    try:
        hosts=host_set(p.url,p.allowed_hosts); validate_url(p.url,set(hosts))
    except Exception as e: raise HTTPException(400,str(e))
    try:
        with db() as c:
            old=c.execute("SELECT url FROM sources WHERE id=?",(sid,)).fetchone()
            if not old: raise HTTPException(404,"频道不存在")
            duplicate=c.execute("SELECT id FROM sources WHERE url=? AND id<>?",(p.url,sid)).fetchone()
            if duplicate: raise HTTPException(409,"这个频道 URL 已存在")
            changed=old["url"]!=p.url
            c.execute("""UPDATE sources SET name=?,region=?,url=?,logo=?,user_agent=?,referer=?,allowed_hosts=?,enabled=?,
                status=CASE WHEN ? THEN '未检测' ELSE status END,
                failure_count=CASE WHEN ? THEN 0 ELSE failure_count END,
                auto_disabled=CASE WHEN ? THEN 0 ELSE auto_disabled END WHERE id=?""",
                (p.name,p.region,p.url,p.logo,p.user_agent,p.referer,json.dumps(hosts),int(p.enabled),
                 int(changed),int(changed),int(changed),sid))
    except sqlite3.IntegrityError:
        raise HTTPException(409,"这个频道 URL 已存在")
    return get_source(sid)

@app.delete("/api/sources/{sid}")
def delete_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    with db() as c:
        cur=c.execute("DELETE FROM sources WHERE id=?",(sid,))
        c.execute("DELETE FROM probe_history WHERE source_id=?",(sid,))
    if not cur.rowcount: raise HTTPException(404,"频道不存在")
    return {"deleted":sid}
@app.post("/api/sources/{sid}/check")
async def check_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request); return await check_one(sid)
@app.post("/api/check-all")
async def check_all(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    global check_task
    admin(authorization,x_admin_token,request)
    if check_state["running"] or collector_state["running"] or probe_operation_lock.locked(): raise HTTPException(409,"收集或检测任务正在运行")
    check_state.update(running=True,error="")
    check_task=asyncio.create_task(run_check_all())
    return {"started":True}

@app.get("/api/check-all/status")
def check_all_status(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    return {k:v for k,v in check_state.items() if k!="results"} | {
        "details_retained":len(check_state["results"]),
        "errors":[x for x in check_state["results"] if x.get("error")]
    }

@app.post("/api/check-all/cancel")
def cancel_check_all(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if not check_state["running"] or check_cancel_event is None:
        raise HTTPException(409,"当前没有正在运行的检测任务")
    check_cancel_event.set()
    return {"cancel_requested":True}
@app.get("/playlist.m3u",response_class=PlainTextResponse)
def playlist(
    mode:str=Query(default="direct",pattern="^(direct|proxy)$"),
    grace:bool=False,
    duplicates:str=Query(default="all",pattern="^(all|fastest)$"),
):
    status_filter="status IN ('分片可访问','复检失败')" if grace else "status='分片可访问'"
    with db() as c:
        rows=c.execute(
            "SELECT * FROM sources WHERE enabled=1 AND "+status_filter+" ORDER BY region,name",
        ).fetchall()
    if duplicates=="fastest":
        selected={}
        for row in rows:
            item=row_dict(row)
            normalized_name=" ".join((item["name"] or "").casefold().split())
            key=(item["region"],normalized_name)
            latency=item["latency_ms"] if item["latency_ms"] is not None else float("inf")
            score=(item["status"]!="分片可访问",latency,item["id"])
            previous=selected.get(key)
            if previous is None or score<previous[0]:
                selected[key]=(score,item)
        rows=[item[1] for item in selected.values()]
        rows.sort(key=lambda item:(item["region"],item["name"].casefold(),item["id"]))
    lines=["#EXTM3U"]
    for row in rows:
        item=row if isinstance(row,dict) else row_dict(row)
        logo=(' tvg-logo="'+item["logo"]+'"') if item["logo"] else ""
        lines.append('#EXTINF:-1 tvg-name="'+item["name"]+'"'+logo+' group-title="'+item["region"]+'",'+item["name"])
        lines.append(proxy_url(item["id"],item["url"],True) if mode=="proxy" else item["url"])
    return "\n".join(lines)+"\n"
async def stream_response(target,hosts,headers,range_header=None,on_close=None):
    client=httpx.AsyncClient(timeout=TIMEOUT,follow_redirects=False,trust_env=False)
    current=target
    request_headers={**headers,"Accept-Encoding":"identity"}
    if range_header:
        request_headers["Range"]=range_header
    released=False
    def release_once():
        nonlocal released
        if not released:
            released=True
            if on_close:
                on_close()
    try:
        for _ in range(5):
            allow_public_url(current,hosts)
            req=client.build_request("GET",current,headers=request_headers)
            r=await client.send(req,stream=True)
            if r.status_code in (301,302,303,307,308):
                loc=r.headers.get("location"); await r.aclose()
                if not loc: raise ValueError("上游重定向缺少 Location")
                current=urljoin(current,loc); continue
            if r.status_code>=400:
                status=r.status_code
                error_headers={}
                for name in ("accept-ranges","content-range","retry-after"):
                    if r.headers.get(name):
                        error_headers[{"accept-ranges":"Accept-Ranges","content-range":"Content-Range","retry-after":"Retry-After"}[name]]=r.headers[name]
                await r.aclose()
                raise HTTPException(status_code=status,detail="上游返回 HTTP "+str(status),headers=error_headers)
            response_headers={"Cache-Control":"no-store"}
            for name in ("accept-ranges","content-range"):
                if r.headers.get(name):
                    response_headers["Accept-Ranges" if name=="accept-ranges" else "Content-Range"]=r.headers[name]
            async def body():
                try:
                    async for chunk in r.aiter_bytes(): yield chunk
                finally:
                    try:
                        await r.aclose()
                    finally:
                        try:
                            await client.aclose()
                        finally:
                            release_once()
            return StreamingResponse(body(),status_code=r.status_code,
                media_type=r.headers.get("content-type","application/octet-stream"),
                headers=response_headers)
        raise ValueError("上游重定向次数过多")
    except Exception:
        await client.aclose()
        raise

def proxy_playlist_cache_get(key):
    if PROXY_PLAYLIST_CACHE_TTL_SECONDS<=0:
        return None
    entry=_PROXY_PLAYLIST_CACHE.get(key)
    if not entry:
        return None
    expires,value=entry
    if expires<=time.monotonic():
        _PROXY_PLAYLIST_CACHE.pop(key,None)
        return None
    return value

def proxy_playlist_cache_set(key,value):
    if PROXY_PLAYLIST_CACHE_TTL_SECONDS<=0:
        return
    current=time.monotonic()
    for old_key,(expires,_) in list(_PROXY_PLAYLIST_CACHE.items()):
        if expires<=current:
            _PROXY_PLAYLIST_CACHE.pop(old_key,None)
    if len(_PROXY_PLAYLIST_CACHE)>=256:
        oldest=min(_PROXY_PLAYLIST_CACHE,key=lambda item:_PROXY_PLAYLIST_CACHE[item][0])
        _PROXY_PLAYLIST_CACHE.pop(oldest,None)
    _PROXY_PLAYLIST_CACHE[key]=(current+PROXY_PLAYLIST_CACHE_TTL_SECONDS,value)

@app.get("/proxy/{sid}")
async def proxy(sid:int,u:str,sig:str,exp:int,pl:int=0,request:Request=None):
    s=get_source(sid)
    if not s["enabled"]: raise HTTPException(403,"频道已停用")
    acquired=False
    try:
        try:
            await asyncio.wait_for(PROXY_STREAM_SEMAPHORE.acquire(),timeout=PROXY_ACQUIRE_TIMEOUT_SECONDS)
            acquired=True
        except asyncio.TimeoutError:
            raise HTTPException(429,"代理并发已满，请稍后重试")
        current_time=int(time.time())
        if exp<current_time or exp>current_time+PROXY_URL_TTL_SECONDS+60:
            raise ValueError("代理链接已过期或有效期无效")
        target=base64.urlsafe_b64decode(u+"="*(-len(u)%4)).decode()
        payload=str(sid)+"|"+target+"|"+str(exp)
        expected=hmac.new(proxy_signing_key().encode(),payload.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError("代理签名无效")
        hosts=set(s["allowed_hosts"]); validate_url(target,hosts)
        headers=headers_for(s)
        is_playlist=bool(pl) or urlparse(target).path.lower().endswith((".m3u8",".m3u"))
        if is_playlist:
            cache_key=(sid,target,tuple(sorted(headers.items())))
            cached=proxy_playlist_cache_get(cache_key)
            if cached is None:
                data,h,final_url,status=await upstream_bytes(target,hosts,headers)
                if 200<=status<300 and data.lstrip().startswith(b"#EXTM3U"):
                    proxy_playlist_cache_set(cache_key,(data,h,final_url,status))
            else:
                data,h,final_url,status=cached
            txt=data.decode("utf-8-sig",errors="replace")
            if not txt.lstrip().startswith("#EXTM3U"): raise ValueError("上游不是有效的 M3U8")
            rewritten=rewrite_playlist(txt,sid,final_url,hosts)
            # Segment proxy requests are separate HTTP requests and reload the
            # persisted source allowlist; retain every CDN host validated here.
            with db() as c:
                c.execute("UPDATE sources SET allowed_hosts=? WHERE id=?",
                          (json.dumps(sorted(hosts),ensure_ascii=False),sid))
            return PlainTextResponse(rewritten,
                media_type="application/vnd.apple.mpegurl",headers={"Cache-Control":"no-store"})
        response=await stream_response(target,hosts,headers,
            request.headers.get("range") if request else None,
            on_close=PROXY_STREAM_SEMAPHORE.release)
        acquired=False
        return response
    except ValueError as e: raise HTTPException(400,str(e))
    except httpx.HTTPStatusError as e:
        status=e.response.status_code
        error_headers={}
        for name in ("accept-ranges","content-range","retry-after"):
            if e.response.headers.get(name):
                error_headers[{"accept-ranges":"Accept-Ranges","content-range":"Content-Range","retry-after":"Retry-After"}[name]]=e.response.headers[name]
        raise HTTPException(status_code=status,detail="上游返回 HTTP "+str(status),headers=error_headers)
    except httpx.HTTPError as e: raise HTTPException(502,"上游请求失败："+str(e)[:200])
    finally:
        if acquired:
            PROXY_STREAM_SEMAPHORE.release()


@app.post("/api/sources/{sid}/enabled")
def set_source_enabled(sid:int,p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    if not isinstance(p.get("enabled"),bool): raise HTTPException(400,"enabled 必须为布尔值")
    with db() as c:
        cur=c.execute("UPDATE sources SET enabled=?,auto_disabled=CASE WHEN ?=1 THEN 0 ELSE auto_disabled END,failure_count=CASE WHEN ?=1 THEN 0 ELSE failure_count END,status=CASE WHEN ?=1 AND status NOT IN ('分片可访问','复检失败') THEN '未检测' ELSE status END,last_error=CASE WHEN ?=1 THEN '' ELSE last_error END WHERE id=?",
                      (int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),sid))
    if not cur.rowcount: raise HTTPException(404,"频道不存在")
    return get_source(sid)

@app.post("/api/sources/bulk")
async def bulk_sources(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None),request:Request=None):
    admin(authorization,x_admin_token,request)
    ids=p.get("source_ids")
    action=p.get("action")
    if not isinstance(ids,list) or not ids or len(ids)>500 or any(type(x) is not int or x<1 for x in ids):
        raise HTTPException(400,"source_ids 必须是 1–500 个正整数")
    ids=list(dict.fromkeys(ids))
    if action in ("enable","disable"):
        enabled=int(action=="enable")
        with db() as c:
            existing={r[0] for r in c.execute("SELECT id FROM sources WHERE id IN ("+",".join("?" for _ in ids)+")",ids).fetchall()}
            if existing:
                marks=",".join("?" for _ in existing)
                c.execute("UPDATE sources SET enabled=?,auto_disabled=CASE WHEN ?=1 THEN 0 ELSE auto_disabled END,failure_count=CASE WHEN ?=1 THEN 0 ELSE failure_count END,status=CASE WHEN ?=1 AND status NOT IN ('分片可访问','复检失败') THEN '未检测' ELSE status END,last_error=CASE WHEN ?=1 THEN '' ELSE last_error END WHERE id IN ("+marks+")",
                          [enabled,enabled,enabled,enabled,enabled]+sorted(existing))
        label="已启用" if enabled else "已停用"
        results=[{"id":sid,"status":label if sid in existing else "频道不存在"} for sid in ids]
        return {"action":action,"updated":len(existing),"succeeded":len(existing),"failed":len(ids)-len(existing),"results":results}
    if action=="delete":
        with db() as c:
            existing={r[0] for r in c.execute("SELECT id FROM sources WHERE id IN ("+",".join("?" for _ in ids)+")",ids).fetchall()}
            if existing:
                marks=",".join("?" for _ in existing)
                c.execute("DELETE FROM sources WHERE id IN ("+marks+")",sorted(existing))
                c.execute("DELETE FROM probe_history WHERE source_id IN ("+marks+")",sorted(existing))
        results=[{"id":sid,"status":"已删除" if sid in existing else "频道不存在"} for sid in ids]
        return {"action":action,"deleted":len(existing),"succeeded":len(existing),"failed":len(ids)-len(existing),"results":results}
    if action=="check":
        results=await check_sources(ids,concurrency=5)
        for item in results:
            item.setdefault("error","")
        succeeded=sum(1 for x in results if x["status"]=="分片可访问")
        failed=sum(1 for x in results if x["status"]!="分片可访问")
        return {"action":action,"total":len(results),"available":succeeded,"failed":failed,
                "auto_disabled":sum(1 for x in results if x["status"]=="连续失败停用"),
                "succeeded":succeeded,"results":results}
    raise HTTPException(400,"不支持的批量操作")

HTML=(STATIC_DIR / "index.html").read_text(encoding="utf-8")
