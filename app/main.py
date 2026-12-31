import asyncio, base64, hashlib, hmac, ipaddress, json, os, re, secrets, socket, sqlite3, time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from .collector import init_collector_db, validate_feed_url, collect_all

DB_PATH=os.getenv("DATABASE_PATH","/data/hkmtv.db")
ADMIN_TOKEN=os.getenv("ADMIN_TOKEN","change-this-token")
APP_VERSION=os.getenv("APP_VERSION","dev")
BUILD_SHA=os.getenv("BUILD_SHA",APP_VERSION)
TIMEOUT=float(os.getenv("REQUEST_TIMEOUT_SECONDS","12"))
MAX_BYTES=2*1024*1024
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
    return sorted(hosts)

def admin(authorization,x_admin_token):
    token=x_admin_token or ""
    if authorization and authorization.lower().startswith("bearer "): token=authorization[7:]
    if ADMIN_TOKEN=="change-this-token" or not ADMIN_TOKEN or token!=ADMIN_TOKEN:
        raise HTTPException(401,"管理令牌未配置或不正确；请先设置 ADMIN_TOKEN")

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
    if s["user_agent"]: h["User-Agent"]=s["user_agent"]
    if s["referer"]: h["Referer"]=s["referer"]
    return h
async def _fetch_playlist_child(url, hosts, headers):
    host=(urlparse(url).hostname or "").lower().rstrip(".")
    if host and host not in hosts:
        public_ip_check(host)
        hosts.add(host)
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
                    if host and host not in hosts:
                        public_ip_check(host)
                        hosts.add(host)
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
        if host and host not in hosts:
            public_ip_check(host)
            hosts.add(host)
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
    if host and host not in hosts:
        public_ip_check(host)
        hosts.add(host)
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

@app.get("/api/region-rules")
def get_region_rules(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT keyword,region FROM region_keyword_rules ORDER BY priority,id"
        ).fetchall()]

@app.post("/api/region-rules")
def update_region_rules(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def get_settings(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return probe_config()

@app.post("/api/settings")
def update_settings(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def bulk_headers(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def list_feeds(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM collection_feeds ORDER BY id DESC").fetchall()]

@app.post("/api/collector/feeds")
def add_feed(p:FeedIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def set_feed_enabled(feed_id:int,p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    if not isinstance(p.get("enabled"),bool): raise HTTPException(400,"enabled 必须为布尔值")
    with db() as c: cur=c.execute("UPDATE collection_feeds SET enabled=? WHERE id=?",(int(p["enabled"]),feed_id))
    if not cur.rowcount: raise HTTPException(404,"收集来源不存在")
    return {"id":feed_id,"enabled":p["enabled"]}

@app.delete("/api/collector/feeds/{feed_id}")
def delete_feed(feed_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: cur=c.execute("DELETE FROM collection_feeds WHERE id=?",(feed_id,))
    if not cur.rowcount: raise HTTPException(404,"收集来源不存在")
    return {"deleted":feed_id}

@app.get("/api/collector/settings")
def get_collector_settings(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return {"interval_days":collector_interval_days()}

@app.post("/api/collector/settings")
def update_collector_settings(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    try: days=int(p.get("interval_days",COLLECTOR_DEFAULT_DAYS))
    except Exception: raise HTTPException(400,"扫描间隔必须是整数天")
    if days<1 or days>365: raise HTTPException(400,"扫描间隔范围为 1 至 365 天")
    set_collector_interval_days(days)
    next_run=datetime.fromtimestamp(time.time()+days*86400,timezone.utc).isoformat(timespec="seconds")
    set_collector_next_run(next_run)
    collector_state["next_run"]=next_run
    return {"interval_days":days,"next_run":next_run}

@app.get("/api/collector/status")
def get_collector_status(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return {**collector_state,"interval_days":collector_interval_days()}

@app.post("/api/collector/run")
async def run_collector(p:dict|None=None,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    mode=(p or {}).get("mode","all")
    if mode not in ("all","fixed"): raise HTTPException(400,"mode 必须为 all 或 fixed")
    return await execute_collection(mode)

@app.get("/api/collector/candidates")
def list_candidates(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: return [dict(r) for r in c.execute("SELECT * FROM collected_candidates WHERE status='待审核' ORDER BY region,name").fetchall()]

@app.post("/api/collector/candidates/{candidate_id}/approve")
def approve_candidate(candidate_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def reject_candidate(candidate_id:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: cur=c.execute("UPDATE collected_candidates SET status='已忽略' WHERE id=? AND status='待审核'",(candidate_id,))
    if not cur.rowcount: raise HTTPException(404,"候选直播源不存在或已处理")
    return {"ignored":candidate_id}

@app.get("/api/sources")
def list_sources(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def add_source(p:SourceIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def update_source(sid:int,p:SourceIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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
def delete_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c:
        cur=c.execute("DELETE FROM sources WHERE id=?",(sid,))
        c.execute("DELETE FROM probe_history WHERE source_id=?",(sid,))
    if not cur.rowcount: raise HTTPException(404,"频道不存在")
    return {"deleted":sid}
@app.post("/api/sources/{sid}/check")
async def check_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token); return await check_one(sid)
@app.post("/api/check-all")
async def check_all(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    global check_task
    admin(authorization,x_admin_token)
    if check_state["running"] or collector_state["running"] or probe_operation_lock.locked(): raise HTTPException(409,"收集或检测任务正在运行")
    check_state.update(running=True,error="")
    check_task=asyncio.create_task(run_check_all())
    return {"started":True}

@app.get("/api/check-all/status")
def check_all_status(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return {k:v for k,v in check_state.items() if k!="results"} | {
        "details_retained":len(check_state["results"]),
        "errors":[x for x in check_state["results"] if x.get("error")]
    }

@app.post("/api/check-all/cancel")
def cancel_check_all(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    if not check_state["running"] or check_cancel_event is None:
        raise HTTPException(409,"当前没有正在运行的检测任务")
    check_cancel_event.set()
    return {"cancel_requested":True}
@app.get("/playlist.m3u",response_class=PlainTextResponse)
def playlist(mode:str=Query(default="direct",pattern="^(direct|proxy)$")):
    with db() as c: rows=c.execute("SELECT * FROM sources WHERE enabled=1 AND status IN ('分片可访问','复检失败') ORDER BY region,name").fetchall()
    lines=["#EXTM3U"]
    for r in rows:
        s=row_dict(r); logo=(' tvg-logo="'+s["logo"]+'"') if s["logo"] else ""
        lines.append('#EXTINF:-1 tvg-name="'+s["name"]+'"'+logo+' group-title="'+s["region"]+'",'+s["name"])
        lines.append(proxy_url(s["id"],s["url"],True) if mode=="proxy" else s["url"])
    return "\n".join(lines)+"\n"
async def stream_response(target,hosts,headers,range_header=None):
    client=httpx.AsyncClient(timeout=TIMEOUT,follow_redirects=False,trust_env=False)
    current=target
    request_headers={**headers,"Accept-Encoding":"identity"}
    if range_header:
        request_headers["Range"]=range_header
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
                    await r.aclose(); await client.aclose()
            return StreamingResponse(body(),status_code=r.status_code,
                media_type=r.headers.get("content-type","application/octet-stream"),
                headers=response_headers)
        raise ValueError("上游重定向次数过多")
    except Exception:
        await client.aclose()
        raise

@app.get("/proxy/{sid}")
async def proxy(sid:int,u:str,sig:str,exp:int,pl:int=0,request:Request=None):
    s=get_source(sid)
    if not s["enabled"]: raise HTTPException(403,"频道已停用")
    try:
        current_time=int(time.time())
        if exp<current_time or exp>current_time+PROXY_URL_TTL_SECONDS+60:
            raise ValueError("代理链接已过期或有效期无效")
        target=base64.urlsafe_b64decode(u+"="*(-len(u)%4)).decode()
        payload=str(sid)+"|"+target+"|"+str(exp)
        expected=hmac.new(proxy_signing_key().encode(),payload.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError("代理签名无效")
        hosts=set(s["allowed_hosts"]); validate_url(target,hosts)
        is_playlist=bool(pl) or urlparse(target).path.lower().endswith((".m3u8",".m3u"))
        if is_playlist:
            data,h,final_url,status=await upstream_bytes(target,hosts,headers_for(s))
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
        return await stream_response(target,hosts,headers_for(s),request.headers.get("range") if request else None)
    except ValueError as e: raise HTTPException(400,str(e))
    except httpx.HTTPStatusError as e:
        status=e.response.status_code
        error_headers={}
        for name in ("accept-ranges","content-range","retry-after"):
            if e.response.headers.get(name):
                error_headers[{"accept-ranges":"Accept-Ranges","content-range":"Content-Range","retry-after":"Retry-After"}[name]]=e.response.headers[name]
        raise HTTPException(status_code=status,detail="上游返回 HTTP "+str(status),headers=error_headers)
    except httpx.HTTPError as e: raise HTTPException(502,"上游请求失败："+str(e)[:200])


@app.post("/api/sources/{sid}/enabled")
def set_source_enabled(sid:int,p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    if not isinstance(p.get("enabled"),bool): raise HTTPException(400,"enabled 必须为布尔值")
    with db() as c:
        cur=c.execute("UPDATE sources SET enabled=?,auto_disabled=CASE WHEN ?=1 THEN 0 ELSE auto_disabled END,failure_count=CASE WHEN ?=1 THEN 0 ELSE failure_count END,status=CASE WHEN ?=1 AND status NOT IN ('分片可访问','复检失败') THEN '未检测' ELSE status END,last_error=CASE WHEN ?=1 THEN '' ELSE last_error END WHERE id=?",
                      (int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),int(p["enabled"]),sid))
    if not cur.rowcount: raise HTTPException(404,"频道不存在")
    return get_source(sid)

@app.post("/api/sources/bulk")
async def bulk_sources(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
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

HTML=r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#101722"><title>HKMTV 管理后台</title>
<style>
:root{color-scheme:dark;--bg:#0d1420;--panel:#172334;--panel2:#1c2a3d;--line:#2a3b52;--muted:#91a2b8;--text:#edf3fb;--blue:#4387ed;--green:#4bd39b;--red:#ff7777;--yellow:#e6c66d;--gray:#8994a4;font-family:system-ui,"Microsoft YaHei",sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text)}button,input,select{font:inherit}button{border:0;border-radius:9px;background:var(--blue);color:white;padding:10px 14px;font-weight:650;cursor:pointer;transition:.15s}button:hover{filter:brightness(1.12)}button:disabled{opacity:.48;cursor:wait}.secondary{background:#34465d}.danger{background:#a43e4b}.ghost{background:#25364c}.shell{max-width:1440px;margin:auto;padding:18px 22px 50px}.topbar{position:sticky;top:0;z-index:20;margin:-18px -22px 18px;padding:13px 22px;background:#101a29ed;backdrop-filter:blur(14px);border-bottom:1px solid var(--line);display:flex;align-items:center;gap:16px;flex-wrap:wrap}.brand{font-size:19px;font-weight:800;white-space:nowrap}.auth{font-size:12px;color:var(--muted);white-space:nowrap}.auth:before{content:"●";color:var(--gray);margin-right:6px}.auth.logged:before{color:var(--green)}.top-actions{display:flex;gap:8px;margin-left:auto;flex-wrap:wrap}.top-actions button{white-space:nowrap}.tabs{display:flex;gap:6px;overflow:auto;margin:0 0 18px;padding:4px 0;position:sticky;top:66px;z-index:15;background:var(--bg)}.tab{background:transparent;color:var(--muted);border:1px solid transparent;white-space:nowrap}.tab.active{background:#1c3454;color:#fff;border-color:#31557f}.view{display:none}.view.active{display:block}.panel{background:var(--panel);border:1px solid var(--line);border-radius:15px;padding:17px;margin:0 0 16px;min-width:0}.panel h2,.panel h3{margin:0 0 13px}.muted{color:var(--muted);font-size:13px}.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:17px}.stat .n{font-size:29px;font-weight:800;line-height:1.3}.stat .k{font-size:13px;color:var(--muted)}.stat.good .n{color:var(--green)}.stat.fail .n{color:var(--red)}.stat.off .n{color:var(--gray)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}.field label{display:block;font-size:12px;color:var(--muted);margin-bottom:5px}input,select{width:100%;padding:11px;border-radius:9px;border:1px solid #40516a;background:#101a28;color:#fff;min-width:0}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.actions button{width:auto}.linkbox{display:flex;align-items:center;gap:10px;flex-wrap:wrap;background:#101a28;padding:12px;border-radius:10px;margin-top:10px}.linkbox code{color:#9ec4ff;overflow-wrap:anywhere;flex:1}.toolbar{position:sticky;top:116px;z-index:10;background:#121e2e;padding:12px;border:1px solid var(--line);border-radius:12px;margin-bottom:12px}.filters{display:grid;grid-template-columns:minmax(180px,2fr) repeat(3,minmax(120px,1fr));gap:8px}.bulkbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:9px}.bulkbar select{max-width:210px}.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:11px}table{width:100%;border-collapse:collapse;min-width:850px;font-size:13px}th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #26374c}th{color:var(--muted);font-weight:600;background:#1b2a3d;position:sticky;top:0}tbody tr:nth-child(even){background:#ffffff05}tbody tr:hover{background:#3b60901c}.status{display:inline-flex;align-items:center;gap:7px;white-space:nowrap}.dot{width:8px;height:8px;border-radius:50%;background:var(--yellow);display:inline-block}.status.good .dot{background:var(--green)}.status.bad .dot{background:var(--red)}.status.warn .dot{background:var(--yellow)}.status.off .dot{background:var(--gray)}.rowactions{display:flex;gap:5px}.rowactions button{padding:7px 9px;font-size:12px}.cards{display:none;gap:9px}.channel-card{background:#1b2a3d;border:1px solid var(--line);border-radius:12px;padding:13px}.channel-head{display:flex;justify-content:space-between;gap:10px}.channel-meta{font-size:12px;color:var(--muted);margin:9px 0}.channel-card .rowactions{flex-wrap:wrap}.pager{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:12px;color:var(--muted);font-size:13px}.pager button{padding:7px 12px}.progress{height:8px;background:#0c1522;border-radius:20px;overflow:hidden;margin:10px 0}.progress>i{display:block;height:100%;width:0;background:linear-gradient(90deg,#4387ed,#4bd39b);transition:width .3s}.steps{display:flex;gap:5px;flex-wrap:wrap;margin:12px 0}.step{padding:7px 10px;border-radius:8px;background:#101a28;color:var(--muted);font-size:12px}.step.active{background:#254a75;color:white}.step.done{color:var(--green)}.feed{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--line)}.feed:last-child{border:0}.toast{position:fixed;right:18px;bottom:18px;z-index:50;background:#263a52;border:1px solid #49617f;padding:12px 16px;border-radius:10px;box-shadow:0 8px 30px #0008;max-width:min(420px,calc(100vw - 36px));opacity:0;transform:translateY(12px);pointer-events:none;transition:.2s}.toast.show{opacity:1;transform:none}.toast.error{border-color:#a94b56}.empty{text-align:center;padding:28px;color:var(--muted)}.hide{display:none!important}.inline{display:inline-flex;align-items:center;gap:7px}
@media(max-width:760px){.shell{padding:10px 12px 35px}.topbar{margin:-10px -12px 12px;padding:10px 12px;gap:9px}.brand{font-size:16px}.auth{display:none}.top-actions{width:100%;margin:0}.top-actions button{flex:1;padding:9px 6px;font-size:12px}.tabs{top:105px}.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.stat{padding:12px}.stat .n{font-size:24px}.filters{grid-template-columns:1fr 1fr}.filters input{grid-column:1/-1}.toolbar{top:151px}.tablewrap{display:none}.cards{display:grid}.panel{padding:13px}.linkbox{align-items:flex-start}.feed{align-items:flex-start}.feed button{padding:7px 9px}}
</style></head><body><div class="shell">
<header class="topbar"><div class="brand">📺 HKMTV</div><div class="auth" id="appVersion">版本读取中…</div><div class="auth" id="authState">未登录</div><div class="top-actions"><button id="collectTop" onclick="collectNow()">立即收集</button><button class="secondary" id="checkTop" onclick="checkAll()">检测全部</button><button class="secondary" onclick="copyLink('direct')">复制订阅地址</button></div></header>
<div class="panel hide" id="checkProgressPanel" style="margin-top:12px"><div style="display:flex;justify-content:space-between;gap:10px;align-items:center"><b id="checkProgressText">正在检测…</b><button class="danger" id="cancelCheckBtn" onclick="cancelCheckAll()">取消检测</button></div><div class="progress"><i id="checkProgressBar"></i></div><div class="muted" id="checkProgressDetail">等待开始</div></div>
<nav class="tabs"><button class="tab active" data-tab="overview">概览</button><button class="tab" data-tab="channels">频道管理</button><button class="tab" data-tab="collector">自动收集</button><button class="tab" data-tab="settings">设置</button></nav>
<section class="view active" id="overview"><div class="stats"><div class="stat"><div class="n" id="totalN">—</div><div class="k">总频道</div></div><div class="stat good"><div class="n" id="availableN">—</div><div class="k">分片可访问</div></div><div class="stat fail"><div class="n" id="failedN">—</div><div class="k">失败 / 待复检</div></div><div class="stat off"><div class="n" id="disabledN">—</div><div class="k">自动停用</div></div></div>
<div class="panel"><h2>订阅地址</h2><div class="muted">只有启用且通过分片检测的频道会进入订阅。</div><div class="linkbox"><b>直连</b><code id="directUrl"></code><button onclick="copyLink('direct')">复制</button></div><div class="linkbox"><b>代理</b><code id="proxyUrl"></code><button class="secondary" onclick="copyLink('proxy')">复制</button></div></div>
<div class="panel"><h2>最近一次收集</h2><div id="overviewCollect" class="muted">正在读取…</div><div class="actions"><button onclick="switchTab('collector')">查看收集详情</button></div></div>
<div class="panel"><h2>快速入口</h2><div class="actions"><button onclick="switchTab('channels')">管理频道</button><button class="secondary" onclick="switchTab('settings')">探测与请求头设置</button></div></div></section>
<section class="view" id="channels"><div class="panel"><h2>频道管理</h2><div class="muted">支持搜索、地区/状态筛选、排序、分页和批量操作。状态详情可点击查看最后错误。</div><details style="margin-top:12px"><summary style="cursor:pointer;color:#9ec4ff">＋ 手动添加频道</summary><div class="grid" style="margin-top:12px"><input id="newName" placeholder="频道名称"><select id="newRegion"><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select><input id="newUrl" placeholder="HLS/M3U8 地址 https://..."><input id="newLogo" placeholder="台标 URL（可选）"><input id="newUA" placeholder="User-Agent（可选）"><input id="newReferer" placeholder="Referer（可选）"><input id="newHosts" placeholder="额外允许域名，逗号分隔"></div><div class="actions"><button onclick="addSource()">添加频道</button></div></details></div>
<div class="toolbar"><div class="filters"><input id="search" placeholder="搜索频道名称…" oninput="applyFilters()"><select id="regionFilter" onchange="applyFilters()"><option value="">全部地区</option><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select><select id="statusFilter" onchange="applyFilters()"><option value="">全部状态</option><option value="good">分片可访问</option><option value="bad">检测失败</option><option value="warn">复检失败</option><option value="off">已停用（含自动停用）</option><option value="unknown">待检测</option></select><select id="enabledFilter" onchange="applyFilters()"><option value="">全部启用状态</option><option value="1">已启用</option><option value="0">已停用</option></select></div>
<div class="bulkbar"><label class="inline"><input id="selectAll" type="checkbox" style="width:auto" onchange="toggleAll(this.checked)"> 全选当前页</label><select id="sortBy" onchange="applyFilters()"><option value="name">按名称排序</option><option value="latency">按延迟排序</option><option value="checked">按最后检测时间</option><option value="failures">按失败次数</option></select><select id="pageSize" onchange="page=1;renderChannels()"><option value="20">每页 20 条</option><option value="50">每页 50 条</option><option value="100">每页 100 条</option></select><select id="bulkAction"><option value="">批量操作…</option><option value="check">批量检测</option><option value="enable">批量启用</option><option value="disable">批量停用</option><option value="headers">批量设置 UA / Referer</option><option value="delete">批量删除</option></select><button class="secondary" onclick="runBulk()">执行</button></div></div>
<div id="channelCards" class="cards"></div><div class="tablewrap"><table><thead><tr><th><input type="checkbox" style="width:auto" onchange="toggleAll(this.checked)"></th><th>频道</th><th>地区</th><th>状态</th><th>延迟</th><th>分辨率</th><th>失败次数</th><th>近 7 日成功率</th><th>最后检测</th><th>操作</th></tr></thead><tbody id="rows"></tbody></table></div><div class="pager"><span id="pageInfo">—</span><div class="actions" style="margin:0"><button class="ghost" onclick="changePage(-1)">上一页</button><button class="ghost" onclick="changePage(1)">下一页</button></div></div></section>
<section class="view" id="collector"><div class="panel"><h2>自动收集</h2><div id="collectorStatus" class="muted">正在读取运行状态…</div><div class="progress"><i id="progressBar"></i></div><div class="steps" id="stageSteps"><span class="step">发现</span><span class="step">扫描来源</span><span class="step">清单检测</span><span class="step">分片检测</span><span class="step">完成</span></div><div class="actions"><button id="collectBtn" onclick="collectNow()">立即收集</button><button class="secondary" onclick="loadCollectorStatus()">刷新状态</button></div></div>
<div class="panel"><h3>最近结果</h3><div class="stats" style="grid-template-columns:repeat(5,minmax(0,1fr))"><div class="stat"><div class="n" id="foundN">—</div><div class="k">新增来源</div></div><div class="stat"><div class="n" id="addedN">—</div><div class="k">新增频道</div></div><div class="stat good"><div class="n" id="passedN">—</div><div class="k">通过检测</div></div><div class="stat fail"><div class="n" id="collectFailedN">—</div><div class="k">检测失败</div></div><div class="stat off"><div class="n" id="autoDisabledN">—</div><div class="k">自动停用</div></div></div><details id="collectFailures" style="margin-top:12px"><summary style="cursor:pointer;color:#9ec4ff">查看来源错误详情</summary><div id="collectFailureList" class="muted" style="margin-top:10px">暂无错误</div></details></div>
<div class="panel"><h3>来源管理</h3><div class="grid"><input id="feedname" placeholder="来源名称"><input id="feedurl" placeholder="公开 M3U 列表 URL"><select id="feedregion"><option>全部</option><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select></div><div class="actions"><button onclick="addFeed()">添加来源</button><select id="collectMode" style="width:auto"><option value="all">固定源 + 自动发现</option><option value="fixed">仅固定 / 已配置来源</option></select></div><div id="feeds" class="muted" style="margin-top:12px">来源加载中…</div></div>
<div class="panel"><h3>订阅地址</h3><div class="linkbox"><b>直连</b><code>/playlist.m3u?mode=direct</code><button onclick="copyLink('direct')">复制</button></div><div class="linkbox"><b>代理</b><code>/playlist.m3u?mode=proxy</code><button class="secondary" onclick="copyLink('proxy')">复制</button></div></div></section>
<section class="view" id="settings"><div class="panel"><h2>管理令牌</h2><div id="loginState" class="muted">未登录</div><div class="grid" id="tokenEntry"><input id="token" type="password" placeholder="输入 Docker 环境变量 ADMIN_TOKEN"></div><div class="actions"><button onclick="saveToken()">登录 / 保存令牌</button><button class="secondary" onclick="logout()">退出登录</button></div><p class="muted">令牌保存在当前浏览器本地；退出后会清除本地令牌。</p></div>
<div class="panel"><h2>探测策略</h2><div class="grid"><div class="field"><label>分片超时（秒，2–60）</label><input id="probeTimeout" type="number" min="2" max="60" value="8"></div><div class="field"><label>重试次数（0–5）</label><input id="probeRetries" type="number" min="0" max="5" value="2"></div><div class="field"><label>重试间隔（毫秒）</label><input id="probeDelay" type="number" min="0" max="5000" value="500"></div><div class="field"><label>深度探测分片数（1–5，1 为轻量）</label><input id="probeSegments" type="number" min="1" max="5" value="1"></div><div class="field"><label>连续失败停用阈值（1–20）</label><input id="failureThreshold" type="number" min="1" max="20" value="3"></div></div><div class="actions"><button onclick="saveProbeSettings()">保存探测策略</button></div></div>
<div class="panel"><h2>地区关键词强制映射</h2><p class="muted">每行一条规则，格式：关键词=地区。按从上到下优先匹配；命中后覆盖自动地区识别。示例：凤凰卫视=香港</p><textarea id="regionRules" rows="6" placeholder="凤凰卫视=香港&#10;CCTV=中国大陆" style="width:100%;min-height:130px"></textarea><div class="actions"><button onclick="saveRegionRules()">保存地区映射</button></div></div>
<div class="panel"><h2>批量请求头</h2><div class="grid"><input id="bulkUA" placeholder="自定义 User-Agent（留空不修改）"><input id="bulkReferer" placeholder="自定义 Referer（留空不修改）"></div><div class="actions"><button onclick="applyBulkHeaders()">应用到所选频道（未选择时全部）</button></div><p class="muted">在频道管理中先勾选频道，可选择仅对选中频道批量设置；也可在此应用到全部。</p></div>
<div class="panel"><h2>自动扫描计划</h2><div class="grid"><div class="field"><label>自动扫描间隔（天，1–365）</label><input id="intervalDays" type="number" min="1" max="365" value="1"></div></div><div class="actions"><button class="secondary" onclick="saveCollectorSettings()">保存扫描间隔</button></div></div></section>
<dialog id="bulkResultDialog" style="background:#172334;color:#edf3fb;border:1px solid #40516a;border-radius:14px;width:min(620px,calc(100vw - 24px));padding:20px"><h3>批量操作结果</h3><p id="bulkResultSummary" class="muted"></p><div id="bulkResultItems" style="max-height:50vh;overflow:auto"></div><div class="actions"><button type="button" onclick="document.getElementById('bulkResultDialog').close()">关闭</button></div></dialog><dialog id="editDialog" style="background:#172334;color:#edf3fb;border:1px solid #40516a;border-radius:14px;width:min(620px,calc(100vw - 24px));padding:20px"><h3>编辑频道</h3><input id="editId" type="hidden"><div class="grid"><input id="editName" placeholder="频道名称"><select id="editRegion"><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select><input id="editUrl" placeholder="HLS/M3U8 地址"><input id="editLogo" placeholder="台标 URL"><input id="editUA" placeholder="User-Agent"><input id="editReferer" placeholder="Referer"><input id="editHosts" placeholder="额外允许域名，逗号分隔"><label class="inline"><input id="editEnabled" type="checkbox" style="width:auto"> 启用频道</label></div><div class="actions"><button type="button" onclick="saveEdit()">保存修改</button><button type="button" class="secondary" onclick="document.getElementById('editDialog').close()">取消</button></div></dialog><div id="toast" class="toast"></div></div>
<script>
const $=id=>document.getElementById(id);let allSources=[],filtered=[],selected=new Set(),page=1,collectorRunning=false,toastTimer;
function token(){return localStorage.getItem('hkmtv_token')||''}
function toast(msg,error=false){let t=$('toast');t.textContent=msg;t.className='toast show'+(error?' error':'');clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.className='toast',2600)}
async function api(path,method='GET',body){let r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':token()},body:body===undefined?undefined:JSON.stringify(body)});let d=await r.json().catch(()=>({detail:r.statusText}));if(!r.ok)throw Error(d.detail||r.statusText);return d}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function switchTab(name){document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('active',x.dataset.tab===name));document.querySelectorAll('.view').forEach(x=>x.classList.toggle('active',x.id===name));if(name==='channels')loadSources();if(name==='collector'){loadCollector();loadCollectorStatus()}}
document.querySelectorAll('.tab').forEach(x=>x.addEventListener('click',()=>switchTab(x.dataset.tab)));
function saveToken(){localStorage.setItem('hkmtv_token',$('token').value.trim());$('token').value='';refreshAuth();loadAll();toast('令牌已保存')}
function logout(){localStorage.removeItem('hkmtv_token');refreshAuth();$('loginState').textContent='已退出';toast('已退出登录')}
function refreshAuth(){let ok=!!token();$('authState').className=ok?'auth logged':'auth';$('authState').textContent=ok?'已登录':'未登录';$('loginState').textContent=ok?'已登录 · 令牌已保存在本机':'未登录';$('tokenEntry').classList.toggle('hide',ok)}
function urlFor(mode){return location.origin+'/playlist.m3u?mode='+mode}
async function copyLink(mode){try{await navigator.clipboard.writeText(urlFor(mode));toast((mode==='direct'?'直连':'代理')+'订阅地址已复制')}catch(e){toast('复制失败，请手动复制：'+urlFor(mode),true)}}
function statusType(s){if(s.auto_disabled||s.status==='连续失败停用'||!s.enabled)return'off';if(s.status==='分片可访问')return'good';if(s.status==='复检失败')return'warn';if(s.status==='检测失败')return'bad';return'unknown'}
function statusHtml(s){let t=statusType(s),label=t==='good'?'分片可访问':t==='off'?(s.auto_disabled||s.status==='连续失败停用'?'自动停用':'已停用'):t==='bad'?s.status:'待检测';return '<span class="status '+t+'" title="点击查看最后错误" onclick="showError('+s.id+')"><i class="dot"></i>'+esc(label)+'</span>'}
async function loadSources(){try{allSources=await api('/api/sources');renderSummary();applyFilters()}catch(e){if(e.message.includes('管理令牌未配置或不正确')){localStorage.removeItem('hkmtv_token');refreshAuth()}toast(e.message,true)}}
function renderSummary(){let a=allSources;$('totalN').textContent=a.length;$('availableN').textContent=a.filter(x=>x.status==='分片可访问').length;$('failedN').textContent=a.filter(x=>['检测失败','复检失败'].includes(x.status)).length;$('disabledN').textContent=a.filter(x=>x.auto_disabled||x.status==='连续失败停用').length}
function applyFilters(){let q=$('search').value.trim().toLowerCase(),reg=$('regionFilter').value,st=$('statusFilter').value,en=$('enabledFilter').value;filtered=allSources.filter(s=>(!q||s.name.toLowerCase().includes(q))&&(!reg||s.region===reg)&&(!st||statusType(s)===st)&&(!en||String(Number(s.enabled))===en));let sort=$('sortBy').value;filtered.sort((a,b)=>sort==='latency'?(a.latency_ms??1e12)-(b.latency_ms??1e12):sort==='checked'?String(b.last_check||'').localeCompare(String(a.last_check||'')):sort==='failures'?(b.failure_count||0)-(a.failure_count||0):a.name.localeCompare(b.name,'zh-CN'));page=1;renderChannels()}
function time(v){if(!v)return'—';let d=new Date(v);return isNaN(d)?v:d.toLocaleString()}
function channelActions(s){return '<div class="rowactions"><button class="secondary" onclick="checkOne('+s.id+')">检测</button><button class="ghost" onclick="openEdit('+s.id+')">编辑</button><button class="ghost" onclick="toggleSource('+s.id+','+(!s.enabled)+')">'+(s.enabled?'停用':'启用')+'</button><button class="danger" onclick="del('+s.id+')">删除</button></div>'}
function renderChannels(){let size=Number($('pageSize').value),pages=Math.max(1,Math.ceil(filtered.length/size));page=Math.min(page,pages);let items=filtered.slice((page-1)*size,page*size);$('pageInfo').textContent='共 '+filtered.length+' 条 · 第 '+page+' / '+pages+' 页';$('rows').innerHTML=items.map(s=>'<tr><td><input type="checkbox" style="width:auto" '+(selected.has(s.id)?'checked':'')+' onchange="selectOne('+s.id+',this.checked)"></td><td>'+esc(s.name)+'</td><td>'+esc(s.region)+'</td><td>'+statusHtml(s)+'</td><td>'+(s.latency_ms??'—')+' ms</td><td>'+esc(s.resolution||'—')+'</td><td>'+(s.failure_count||0)+'</td><td>'+(s.success_rate_7d==null?'暂无':s.success_rate_7d+'% ('+s.checks_7d+'次)')+'</td><td>'+esc(time(s.last_check))+'</td><td>'+channelActions(s)+'</td></tr>').join('');$('channelCards').innerHTML=items.map(s=>'<article class="channel-card"><div class="channel-head"><b>'+esc(s.name)+'</b>'+statusHtml(s)+'</div><div class="channel-meta">'+esc(s.region)+' · '+(s.latency_ms??'—')+' ms · '+esc(s.resolution||'未知分辨率')+'<br>连续失败 '+(s.failure_count||0)+' 次 · 近 7 日成功率 '+(s.success_rate_7d==null?'暂无':s.success_rate_7d+'% ('+s.checks_7d+'次)')+'<br>'+esc(time(s.last_check))+'<br>'+(s.enabled?'已启用':'已停用')+'</div>'+channelActions(s)+'<label class="inline" style="margin-top:10px"><input type="checkbox" style="width:auto" '+(selected.has(s.id)?'checked':'')+' onchange="selectOne('+s.id+',this.checked)"> 选择</label></article>').join('')||'<div class="empty">还没有频道，点击“立即收集”或手动添加。</div>';let ids=items.map(x=>x.id);$('selectAll').checked=ids.length>0&&ids.every(x=>selected.has(x))}
function changePage(n){let pages=Math.max(1,Math.ceil(filtered.length/Number($('pageSize').value)));page=Math.max(1,Math.min(pages,page+n));renderChannels()}
function selectOne(id,on){on?selected.add(id):selected.delete(id);renderChannels()}
function toggleAll(on){let size=Number($('pageSize').value),items=filtered.slice((page-1)*size,page*size);items.forEach(s=>on?selected.add(s.id):selected.delete(s.id));renderChannels()}
function selectedIds(){return [...selected]}
function showBulkResults(action,d){let items=d.results||[],ok=items.filter(x=>action==='check'?x.status==='分片可访问':!x.error&&x.status!=='频道不存在'),bad=items.filter(x=>!ok.includes(x));$('bulkResultSummary').textContent='成功 '+ok.length+' 项 · 失败 '+bad.length+' 项'+(action==='check'?' · 自动停用 '+(d.auto_disabled||0)+' 项':'');$('bulkResultItems').innerHTML=items.map(x=>'<div class="feed"><b>频道 #'+esc(x.id)+'</b><span style="color:'+(x.status==='分片可访问'||x.status==='已启用'||x.status==='已停用'||x.status==='已删除'?'var(--green)':'var(--red)')+'">'+esc(x.status||'失败')+(x.error?'：'+esc(x.error):'')+'</span></div>').join('')||'没有返回逐项结果';$('bulkResultDialog').showModal()}
async function runBulk(){let action=$('bulkAction').value,ids=selectedIds();if(!action)return toast('请先选择批量操作',true);if(!ids.length)return toast('请先勾选频道',true);if(action==='headers'){switchTab('settings');$('bulkUA').focus();return toast('请求头可应用到所选 '+ids.length+' 个频道')}if(action==='delete'&&!confirm('确定删除选中的 '+ids.length+' 个频道？此操作不可撤销。'))return;try{let d=await api('/api/sources/bulk','POST',{action,source_ids:ids});selected.clear();showBulkResults(action,d);await loadSources()}catch(e){toast(e.message,true)}}
async function toggleSource(id,enabled){try{await api('/api/sources/'+id+'/enabled','POST',{enabled});toast(enabled?'频道已启用':'频道已停用');await loadSources()}catch(e){toast(e.message,true)}}
function openEdit(id){let s=allSources.find(x=>x.id===id);if(!s)return;$('editId').value=id;$('editName').value=s.name;$('editRegion').value=s.region;$('editUrl').value=s.url;$('editLogo').value=s.logo||'';$('editUA').value=s.user_agent||'';$('editReferer').value=s.referer||'';$('editHosts').value=(s.allowed_hosts||[]).join(',');$('editEnabled').checked=!!s.enabled;$('editDialog').showModal()}
async function saveEdit(){let id=Number($('editId').value);try{await api('/api/sources/'+id,'PUT',{name:$('editName').value,region:$('editRegion').value,url:$('editUrl').value,logo:$('editLogo').value,user_agent:$('editUA').value,referer:$('editReferer').value,allowed_hosts:$('editHosts').value,enabled:$('editEnabled').checked});$('editDialog').close();toast('频道信息已更新');await loadSources()}catch(e){toast(e.message,true)}}
async function addSource(){try{await api('/api/sources','POST',{name:$('newName').value,region:$('newRegion').value,url:$('newUrl').value,logo:$('newLogo').value,user_agent:$('newUA').value,referer:$('newReferer').value,allowed_hosts:$('newHosts').value});['newName','newUrl','newLogo','newUA','newReferer','newHosts'].forEach(k=>$(k).value='');toast('频道已添加，等待检测');await loadSources()}catch(e){toast(e.message,true)}}
async function checkOne(id){try{let d=await api('/api/sources/'+id+'/check','POST');toast(d.status+(d.error?'：'+d.error:''),d.status!=='分片可访问');await loadSources()}catch(e){toast(e.message,true)}}
async function checkAll(){let b=$('checkTop');b.disabled=true;b.textContent='启动中…';$('checkProgressPanel').classList.remove('hide');try{await api('/api/check-all','POST');toast('检测任务已启动');await pollCheckAll()}catch(e){toast(e.message,true);b.disabled=false;b.textContent='检测全部'}}
async function pollCheckAll(){while(true){let d=await api('/api/check-all/status');let pct=d.total?Math.round(d.completed/d.total*100):100;$('checkProgressBar').style.width=pct+'%';$('checkProgressText').textContent=d.running?'检测进度 '+d.completed+' / '+d.total:(d.cancelled?'检测已取消':'检测完成');$('checkProgressDetail').textContent='可用 '+d.available+' · 失败 '+d.failed+' · 自动停用 '+d.auto_disabled+(d.cancelled?' · 未完成 '+Math.max(0,d.total-d.completed):'');$('checkTop').disabled=!!d.running;$('checkTop').textContent=d.running?'检测中…':'检测全部';$('cancelCheckBtn').disabled=!d.running;if(!d.running){await loadSources();let reasons=(d.errors||[]).slice(0,3).map(x=>'#'+x.id+' '+(x.error||x.status)).join('；');toast((d.cancelled?'已取消':'检测完成')+'：已检查 '+d.completed+'/'+d.total+'，可用 '+d.available+'，失败 '+d.failed+'，自动停用 '+d.auto_disabled+(reasons?'。失败原因：'+reasons:''),d.failed>0);break}await new Promise(resolve=>setTimeout(resolve,900))}}
async function cancelCheckAll(){try{await api('/api/check-all/cancel','POST');$('cancelCheckBtn').disabled=true;toast('已请求取消，正在结束当前检测')}catch(e){toast(e.message,true)}}
async function del(id){if(!confirm('确定删除这个频道？'))return;try{await api('/api/sources/'+id,'DELETE');selected.delete(id);toast('频道已删除');await loadSources()}catch(e){toast(e.message,true)}}
function showError(id){let s=allSources.find(x=>x.id===id);if(s)toast(s.last_error?'最近错误：'+s.last_error:'暂无错误记录')}
async function applyBulkHeaders(){let p={},ids=selectedIds();if($('bulkUA').value.trim())p.user_agent=$('bulkUA').value;if($('bulkReferer').value.trim())p.referer=$('bulkReferer').value;if(!Object.keys(p).length)return toast('请至少填写一个请求头',true);if(ids.length)p.source_ids=ids;try{let d=await api('/api/sources/bulk-headers','POST',p);toast('已更新 '+d.updated+' 个频道请求头');$('bulkUA').value='';$('bulkReferer').value=''}catch(e){toast(e.message,true)}}
async function loadProbeSettings(){try{let d=await api('/api/settings');$('probeTimeout').value=d.timeout_seconds;$('probeRetries').value=d.retries;$('probeDelay').value=d.retry_delay_ms;$('probeSegments').value=d.segment_samples;$('failureThreshold').value=d.failure_threshold;await loadRegionRules()}catch(e){toast(e.message,true)}}
async function loadRegionRules(){try{let rules=await api('/api/region-rules');$('regionRules').value=rules.map(x=>x.keyword+'='+x.region).join('\n')}catch(e){toast(e.message,true)}}
async function saveRegionRules(){try{let rules=$('regionRules').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean).map(line=>{let i=line.lastIndexOf('=');if(i<=0)throw Error('规则格式错误：'+line);return {keyword:line.slice(0,i).trim(),region:line.slice(i+1).trim()}});let d=await api('/api/region-rules','POST',{rules});toast('已保存 '+d.count+' 条地区映射规则')}catch(e){toast(e.message,true)}}
async function saveProbeSettings(){try{let p={timeout_seconds:Number($('probeTimeout').value),retries:Number($('probeRetries').value),retry_delay_ms:Number($('probeDelay').value),segment_samples:Number($('probeSegments').value),failure_threshold:Number($('failureThreshold').value)};await api('/api/settings','POST',p);toast('探测策略已保存')}catch(e){toast(e.message,true)}}
async function addFeed(){try{await api('/api/collector/feeds','POST',{name:$('feedname').value,url:$('feedurl').value,region:$('feedregion').value});$('feedname').value='';$('feedurl').value='';toast('收集来源已添加');await loadCollector()}catch(e){toast(e.message,true)}}
async function toggleFeed(id,enabled){try{await api('/api/collector/feeds/'+id+'/enabled','POST',{enabled});toast(enabled?'来源已启用':'来源已停用');await loadCollector()}catch(e){toast(e.message,true)}}
async function delFeed(id){if(!confirm('删除这个收集来源？'))return;try{await api('/api/collector/feeds/'+id,'DELETE');toast('来源已删除');await loadCollector()}catch(e){toast(e.message,true)}}
async function loadCollector(){try{let fs=await api('/api/collector/feeds');$('feeds').innerHTML=fs.map(f=>'<div class="feed"><div><b>'+esc(f.name)+'</b><div class="muted">'+(f.source_type==='discovery'?'发现源':'固定源')+' · '+esc(f.region)+' · 上次运行 '+esc(time(f.last_run))+' · 新增 '+(f.last_count||0)+(f.last_error?'<br><span style="color:var(--red)">'+esc(f.last_error)+'</span>':'')+'</div></div><div class="rowactions"><button class="ghost" onclick="toggleFeed('+f.id+','+(!f.enabled)+')">'+(f.enabled?'停用':'启用')+'</button><button class="danger" onclick="delFeed('+f.id+')">删除</button></div></div>').join('')||'暂无收集来源'}catch(e){$('feeds').textContent=e.message}}
async function loadCollectorSettings(){try{$('intervalDays').value=(await api('/api/collector/settings')).interval_days}catch(e){}}
async function saveCollectorSettings(){try{let days=Number($('intervalDays').value);if(!Number.isInteger(days)||days<1||days>365)throw Error('请输入 1 至 365 的整数天');await api('/api/collector/settings','POST',{interval_days:days});toast('自动扫描间隔已保存');await loadCollectorStatus()}catch(e){toast(e.message,true)}}
function fmt(v){return v?new Date(v).toLocaleString():'暂无'}
function stageIndex(s){let x=String(s||'').toLowerCase();if(x.includes('扫描固定来源')||x.includes('扫描来源'))return 1;if(x.includes('搜索公开网页')||x.includes('发现'))return 0;if(x.includes('检测可用性')||x.includes('候选')||x.includes('清单'))return 2;if(x.includes('第三层')||x.includes('分片')||x.includes('健康'))return 3;if(x.includes('完成'))return 4;return -1}
async function loadCollectorStatus(){try{let d=await api('/api/collector/status');collectorRunning=!!d.running;$('collectBtn').disabled=collectorRunning;$('collectBtn').textContent=collectorRunning?'运行中…':'立即收集';$('collectTop').disabled=collectorRunning;$('collectTop').textContent=collectorRunning?'收集中…':'立即收集';let ix=stageIndex(d.stage);$('progressBar').style.width=collectorRunning?Math.max(8,(ix+1)*20)+'%':(d.finished_at?'100%':'0%');$('stageSteps').innerHTML=['发现','扫描来源','清单检测','分片检测','完成'].map((x,i)=>'<span class="step '+(i<ix?'done':i===ix?'active':!collectorRunning&&d.finished_at?'done':'')+'">'+x+'</span>').join('');let h='<b>状态：</b> '+(d.running?'<span style="color:var(--green)">运行中</span>':'空闲')+' · <b>当前阶段：</b> '+esc(d.stage||'—')+'<br><b>开始：</b> '+fmt(d.started_at)+' · <b>最近完成：</b> '+fmt(d.finished_at)+'<br><b>下次自动扫描：</b> '+fmt(d.next_run)+' · <b>间隔：</b> '+d.interval_days+' 天';if(d.last_error)h+='<br><span style="color:var(--red)">'+esc(d.last_error)+'</span>';$('collectorStatus').innerHTML=h;$('overviewCollect').textContent=d.last_result?'最近完成 '+fmt(d.finished_at)+'；新增频道 '+(d.last_result.added||0)+'；分片通过 '+((d.last_result.health_check||{}).available||0)+'；失败 '+((d.last_result.health_check||{}).failed||0):'暂无收集记录';let r=d.last_result||{},disc=r.discovery||{},hc=r.health_check||{};$('foundN').textContent=disc.new_sources||0;$('addedN').textContent=r.added||0;$('passedN').textContent=hc.available??r.available??0;$('collectFailedN').textContent=hc.failed||0;$('autoDisabledN').textContent=hc.auto_disabled||0;let errors=(r.results||[]).filter(x=>x.error),channelErrors=hc.errors||[];let discoveryErrors=disc.errors||[];$('collectFailureList').innerHTML=[...errors.map(x=>'<div class="feed"><b>'+esc(x.feed_id?'来源 #'+x.feed_id:'来源')+'</b><span style="color:var(--red)">'+esc(x.error)+'</span></div>'),...channelErrors.map(x=>'<div class="feed"><b>频道 #'+esc(x.id)+'</b><span style="color:var(--red)">'+esc(x.error)+'</span></div>'),...discoveryErrors.map(x=>'<div class="feed"><b>自动发现</b><span style="color:var(--red)">'+esc(x)+'</span></div>')].join('')||'暂无失败记录';$('collectFailures').classList.toggle('hide',!errors.length&&!channelErrors.length&&!discoveryErrors.length)}catch(e){$('collectorStatus').textContent=e.message}}
async function collectNow(){let b=$('collectBtn');b.disabled=true;b.textContent='运行中…';$('collectTop').disabled=true;try{await api('/api/collector/run','POST',{mode:$('collectMode').value});toast('收集任务已启动');}catch(e){toast(e.message,true)}finally{await loadCollectorStatus();await loadCollector();await loadSources()}}
async function loadVersion(){try{let d=await fetch('/api/version').then(r=>r.json());$('appVersion').textContent='版本 '+(d.build_short||d.version)}catch(e){$('appVersion').textContent='版本未知'}}
async function loadAll(){await loadVersion();await loadSources();await loadProbeSettings();await loadCollectorSettings();await loadCollector();await loadCollectorStatus();try{let d=await api('/api/check-all/status');if(d.running){$('checkProgressPanel').classList.remove('hide');$('checkTop').disabled=true;$('checkTop').textContent='检测中…';pollCheckAll()}}catch(e){}}
refreshAuth();$('directUrl').textContent=urlFor('direct');$('proxyUrl').textContent=urlFor('proxy');loadAll();setInterval(loadCollectorStatus,4000);
</script></body></html>"""
