import asyncio, base64, hashlib, hmac, ipaddress, json, os, re, socket, sqlite3, time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import httpx
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field
from .collector import init_collector_db, validate_feed_url, collect_all

DB_PATH=os.getenv("DATABASE_PATH","/data/hkmtv.db")
ADMIN_TOKEN=os.getenv("ADMIN_TOKEN","change-this-token")
TIMEOUT=float(os.getenv("REQUEST_TIMEOUT_SECONDS","12"))
MAX_BYTES=2*1024*1024
REGIONS={"中国大陆","香港","澳门","台湾"}

def db():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".",exist_ok=True)
    with db() as c:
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
            validate_url(current,hosts)
            r=await client.get(current,headers=headers)
            if r.status_code in (301,302,303,307,308):
                loc=r.headers.get("location")
                if not loc: raise ValueError("上游重定向缺少 Location")
                current=urljoin(str(r.url),loc); continue
            r.raise_for_status()
            if len(r.content)>limit: raise ValueError("上游响应超过大小限制")
            return r.content,r.headers,str(r.url),r.status_code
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
    # Follow one variant level, then request the first media segment. This is a
    # lightweight real-stream probe, not a guarantee of continuous playback.
    def first_media_uri(text):
        for line in text.splitlines():
            line=line.strip()
            if line and not line.startswith("#"):
                return urljoin(playlist_url,line)
        return ""
    target=first_media_uri(playlist_text)
    if not target:
        raise ValueError("播放清单没有媒体分片地址")
    if urlparse(target).path.lower().endswith(".m3u8"):
        child_text,child_url=await _fetch_playlist_child(target,hosts,headers)
        if not child_text.lstrip().startswith("#EXTM3U"):
            raise ValueError("HLS 子清单格式无效")
        playlist_text,playlist_url=child_text,child_url
        target=first_media_uri(playlist_text)
        if not target:
            raise ValueError("HLS 子清单没有媒体分片")
    host=(urlparse(target).hostname or "").lower().rstrip(".")
    if host and host not in hosts:
        public_ip_check(host)
        hosts.add(host)
    return await _probe_media_segment(target,hosts,headers)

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
        return {"id":sid,"status":"分片可访问","latency_ms":ms,"resolution":res,"segment_status":segment_status}
    except Exception as e:
        ms=int((time.monotonic()-start)*1000); msg=str(e)[:500]
        with db() as c:
            row=c.execute("SELECT failure_count,status FROM sources WHERE id=?",(sid,)).fetchone()
            failures=(row["failure_count"] if row else 0)+1
            was_verified=bool(row and row["status"]=="分片可访问")
            auto_off=failures>=probe_config()["failure_threshold"]
            label="连续失败停用" if auto_off else ("复检失败" if was_verified else "检测失败")
            stored_status="连续失败停用" if auto_off else ("分片可访问" if was_verified else "检测失败")
            c.execute("""UPDATE sources SET status=?,latency_ms=?,last_check=?,last_error=?,
                failure_count=?,enabled=CASE WHEN ? THEN 0 ELSE enabled END,
                auto_disabled=CASE WHEN ? THEN 1 ELSE auto_disabled END WHERE id=?""",
                (stored_status,ms,now(),msg,failures,int(auto_off),int(auto_off),sid))
        return {"id":sid,"status":label,"failure_count":failures,"error":msg}

async def check_sources(ids, concurrency=5):
    sem=asyncio.Semaphore(concurrency)
    async def run(sid):
        async with sem:
            return await check_one(sid)
    return await asyncio.gather(*(run(sid) for sid in ids))

def enc(url): return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
def proxy_url(sid,url,playlist=False):
    sig=hmac.new(ADMIN_TOKEN.encode(),(str(sid)+"|"+url).encode(),hashlib.sha256).hexdigest()
    is_pl=playlist or urlparse(url).path.lower().endswith((".m3u8",".m3u"))
    return "/proxy/"+str(sid)+"?u="+enc(url)+"&sig="+sig+("&pl=1" if is_pl else "")
def rewrite_playlist(txt,sid,base,hosts):
    out=[]
    for line in txt.splitlines():
        st=line.strip()
        if not st: out.append(line); continue
        if st.startswith("#"):
            def repl(m):
                raw=m.group(2)
                if raw.startswith("data:"): return m.group(0)
                target=urljoin(base,raw); validate_url(target,hosts)
                return m.group(1)+proxy_url(sid,target)+m.group(3)
            out.append(re.sub(r'(URI=")([^"]+)(")',repl,line))
        else:
            target=urljoin(base,st); validate_url(target,hosts); out.append(proxy_url(sid,target))
    return "\n".join(out)+"\n"

COLLECTOR_DEFAULT_DAYS=1
collector_state={"running":False,"stage":"空闲","started_at":"","finished_at":"","last_result":None,"last_error":"","next_run":""}
collector_lock=asyncio.Lock()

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

async def execute_collection():
    if collector_lock.locked():
        raise HTTPException(409,"自动收集正在运行，请稍后查看状态")
    async with collector_lock:
        collector_state.update(running=True,stage="准备启动",started_at=now(),last_error="")
        try:
            result=await collect_all(lambda stage: collector_state.update(stage=stage))
            collector_state.update(stage="第三层：检测媒体分片并清理失效频道")
            with db() as c:
                ids=[r[0] for r in c.execute("SELECT id FROM sources WHERE enabled=1 OR auto_disabled=1").fetchall()]
            checks=await check_sources(ids,concurrency=5)
            result["health_check"]={
                "total":len(checks),
                "available":sum(1 for x in checks if x["status"]=="分片可访问"),
                "failed":sum(1 for x in checks if x["status"] in ("检测失败","复检失败")),
                "auto_disabled":sum(1 for x in checks if x["status"]=="连续失败停用")
            }
            collector_state.update(last_result=result,last_error="")
            return result
        except Exception as exc:
            collector_state.update(last_error=str(exc)[:500])
            raise
        finally:
            collector_state.update(running=False,stage="已完成",finished_at=now(),
                next_run=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds"))

async def collector_scheduler():
    collector_state["next_run"]=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds")
    while True:
        await asyncio.sleep(10)
        if collector_state["running"]: continue
        try:
            due=datetime.fromisoformat(collector_state["next_run"]).timestamp() if collector_state["next_run"] else 0
            if time.time()>=due: await execute_collection()
        except HTTPException: pass
        except Exception as exc:
            collector_state.update(last_error=str(exc)[:500],finished_at=now(),
                next_run=datetime.fromtimestamp(time.time()+collector_interval_days()*86400,timezone.utc).isoformat(timespec="seconds"))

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
def health(): return {"ok":True,"service":"HKMTV"}
@app.get("/",response_class=HTMLResponse)
def home(): return HTML

@app.get("/api/settings")
def get_settings(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return probe_config()

@app.post("/api/settings")
def update_settings(p:dict,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    bounds={"timeout_seconds":(2,60),"retries":(0,5),"retry_delay_ms":(0,5000),"failure_threshold":(1,20)}
    current=probe_config()
    for key,(low,high) in bounds.items():
        if key in p:
            try: value=int(p[key])
            except Exception: raise HTTPException(400,key+" 必须是整数")
            if value<low or value>high: raise HTTPException(400,key+" 超出允许范围")
            set_probe_setting({"timeout_seconds":"probe_timeout_seconds","retries":"probe_retries","retry_delay_ms":"probe_retry_delay_ms"}.get(key,key),value)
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
            cur=c.execute("INSERT INTO collection_feeds(name,url,region,created_at) VALUES(?,?,?,?)",(p.name,p.url,p.region,now()))
            fid=cur.lastrowid
    except sqlite3.IntegrityError: raise HTTPException(409,"这个收集来源已经存在")
    return {"id":fid,"name":p.name,"url":p.url,"region":p.region}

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
    collector_state["next_run"]=datetime.fromtimestamp(time.time()+days*86400,timezone.utc).isoformat(timespec="seconds")
    return {"interval_days":days,"next_run":collector_state["next_run"]}

@app.get("/api/collector/status")
def get_collector_status(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return {**collector_state,"interval_days":collector_interval_days()}

@app.post("/api/collector/run")
async def run_collector(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return await execute_collection()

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
        cur=c.execute("INSERT INTO sources(name,region,url,logo,allowed_hosts,enabled,status,created_at) VALUES(?,?,?,?,?,1,'未检测',?)",(item["name"],item["region"],item["url"],item["logo"],json.dumps(hosts),now()))
        c.execute("UPDATE collected_candidates SET status='已导入' WHERE id=?",(candidate_id,))
        sid=cur.lastrowid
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
    with db() as c: rows=c.execute("SELECT * FROM sources ORDER BY region,name").fetchall()
    return [row_dict(r) for r in rows]
@app.post("/api/sources")
def add_source(p:SourceIn,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    if p.region not in REGIONS: raise HTTPException(400,"地区必须为中国大陆、香港、澳门或台湾")
    try:
        hosts=host_set(p.url,p.allowed_hosts); validate_url(p.url,set(hosts))
    except Exception as e: raise HTTPException(400,str(e))
    with db() as c:
        cur=c.execute("INSERT INTO sources(name,region,url,logo,user_agent,referer,allowed_hosts,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (p.name,p.region,p.url,p.logo,p.user_agent,p.referer,json.dumps(hosts),int(p.enabled),now()))
        sid=cur.lastrowid
    return get_source(sid)
@app.delete("/api/sources/{sid}")
def delete_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: cur=c.execute("DELETE FROM sources WHERE id=?",(sid,))
    if not cur.rowcount: raise HTTPException(404,"频道不存在")
    return {"deleted":sid}
@app.post("/api/sources/{sid}/check")
async def check_source(sid:int,authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token); return await check_one(sid)
@app.post("/api/check-all")
async def check_all(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    with db() as c: ids=[r[0] for r in c.execute("SELECT id FROM sources WHERE enabled=1 OR auto_disabled=1").fetchall()]
    results=await check_sources(ids,concurrency=5)
    return {"total":len(results),"available":sum(1 for x in results if x["status"]=="分片可访问"),
            "failed":sum(1 for x in results if x["status"] in ("检测失败","复检失败")),
            "auto_disabled":sum(1 for x in results if x["status"]=="连续失败停用"),"results":results}
@app.get("/playlist.m3u",response_class=PlainTextResponse)
def playlist(mode:str=Query(default="direct",pattern="^(direct|proxy)$")):
    with db() as c: rows=c.execute("SELECT * FROM sources WHERE enabled=1 AND status='分片可访问' ORDER BY region,name").fetchall()
    lines=["#EXTM3U"]
    for r in rows:
        s=row_dict(r); logo=(' tvg-logo="'+s["logo"]+'"') if s["logo"] else ""
        lines.append('#EXTINF:-1 tvg-name="'+s["name"]+'"'+logo+' group-title="'+s["region"]+'",'+s["name"])
        lines.append(proxy_url(s["id"],s["url"],True) if mode=="proxy" else s["url"])
    return "\n".join(lines)+"\n"
async def stream_response(target,hosts,headers):
    client=httpx.AsyncClient(timeout=TIMEOUT,follow_redirects=False,trust_env=False)
    current=target
    try:
        for _ in range(5):
            validate_url(current,hosts)
            req=client.build_request("GET",current,headers=headers)
            r=await client.send(req,stream=True)
            if r.status_code in (301,302,303,307,308):
                loc=r.headers.get("location"); await r.aclose()
                if not loc: raise ValueError("上游重定向缺少 Location")
                current=urljoin(current,loc); continue
            if r.status_code>=400:
                status=r.status_code; await r.aclose()
                raise ValueError("上游返回 HTTP "+str(status))
            async def body():
                try:
                    async for chunk in r.aiter_bytes(): yield chunk
                finally:
                    await r.aclose(); await client.aclose()
            return StreamingResponse(body(),status_code=r.status_code,
                media_type=r.headers.get("content-type","application/octet-stream"),
                headers={"Cache-Control":"no-store","Accept-Ranges":r.headers.get("accept-ranges","none")})
        raise ValueError("上游重定向次数过多")
    except Exception:
        await client.aclose()
        raise

@app.get("/proxy/{sid}")
async def proxy(sid:int,u:str,sig:str,pl:int=0):
    s=get_source(sid)
    if not s["enabled"]: raise HTTPException(403,"频道已停用")
    try:
        target=base64.urlsafe_b64decode(u+"="*(-len(u)%4)).decode()
        expected=hmac.new(ADMIN_TOKEN.encode(),(str(sid)+"|"+target).encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError("代理签名无效")
        hosts=set(s["allowed_hosts"]); validate_url(target,hosts)
        is_playlist=bool(pl) or urlparse(target).path.lower().endswith((".m3u8",".m3u"))
        if is_playlist:
            data,h,final_url,status=await upstream_bytes(target,hosts,headers_for(s))
            txt=data.decode("utf-8-sig",errors="replace")
            if not txt.lstrip().startswith("#EXTM3U"): raise ValueError("上游不是有效的 M3U8")
            return PlainTextResponse(rewrite_playlist(txt,sid,final_url,hosts),
                media_type="application/vnd.apple.mpegurl",headers={"Cache-Control":"no-store"})
        return await stream_response(target,hosts,headers_for(s))
    except ValueError as e: raise HTTPException(400,str(e))
    except httpx.HTTPError as e: raise HTTPException(502,"上游请求失败："+str(e)[:200])

HTML=r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HKMTV 全地区直播管理</title>
<style>
:root{color-scheme:dark;font-family:system-ui,"Microsoft YaHei",sans-serif;background:#101722;color:#e8eef7}body{margin:0;padding:22px;max-width:1100px;margin:auto}h1{margin:0 0 6px}.muted{color:#9eacbd;font-size:13px}.panel{background:#192434;border:1px solid #2c3b50;border-radius:14px;padding:16px;margin:16px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}input,select,button{box-sizing:border-box;width:100%;padding:11px;border-radius:8px;border:1px solid #40516a;background:#101a28;color:#fff}button{background:#2865c7;border:0;cursor:pointer;font-weight:600}.secondary{background:#34465d}.danger{background:#9b3944}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.actions button{width:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:10px 7px;border-bottom:1px solid #2b3b50}th{color:#9eacbd}.ok{color:#4bd39b}.bad{color:#ff7777}.unknown{color:#e6c66d}a{color:#8dbbff;margin-right:18px}@media(max-width:600px){body{padding:13px}.hide-mobile{display:none}table{font-size:12px}}
</style></head><body><h1>📺 HKMTV 全地区直播管理</h1><div class="muted">大陆宽带实测 · HLS/M3U8 · Docker 自托管</div>
<section class="panel"><b>管理令牌</b><p class="muted">令牌保存在当前浏览器。请先设置 Docker 环境变量 ADMIN_TOKEN。</p><input id="token" type="password" placeholder="输入 ADMIN_TOKEN"><div class="actions"><button onclick="saveToken()">保存令牌</button><button class="secondary" onclick="checkAll()">检测全部</button></div></section>
<section class="panel"><h3>探测与停用策略</h3><div class="grid"><div><label class="muted">分片请求超时（秒，2–60）</label><input id="probeTimeout" type="number" min="2" max="60" value="8"></div><div><label class="muted">失败重试次数（0–5）</label><input id="probeRetries" type="number" min="0" max="5" value="2"></div><div><label class="muted">重试间隔（毫秒，0–5000）</label><input id="probeDelay" type="number" min="0" max="5000" value="500"></div><div><label class="muted">连续失败停用阈值（1–20）</label><input id="failureThreshold" type="number" min="1" max="20" value="3"></div></div><div class="actions"><button onclick="saveProbeSettings()">保存探测策略</button></div><p class="muted">默认超时 8 秒、重试 2 次、间隔 500 毫秒、连续失败 3 次停用。恢复后自动重新启用。</p></section>
<section class="panel"><h3>批量请求头设置</h3><div class="grid"><input id="bulkUA" placeholder="批量 User-Agent（留空不修改）"><input id="bulkReferer" placeholder="批量 Referer（留空不修改）"></div><div class="actions"><button onclick="applyBulkHeaders()">应用到全部频道</button></div><p class="muted">批量设置会覆盖全部现有频道的对应请求头；新增频道仍可单独填写。留空的字段不会被修改。</p></section>
<section class="panel"><h3>添加频道</h3><div class="grid"><input id="name" placeholder="频道名称"><select id="region"><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select><input id="url" placeholder="官方 HLS/M3U8 地址 https://..."><input id="logo" placeholder="台标 URL（可选）"><input id="ua" placeholder="User-Agent（可选）"><input id="referer" placeholder="Referer（可选）"><input id="hosts" placeholder="额外允许域名，逗号分隔"></div><div class="actions"><button onclick="addSource()">添加频道</button></div><p class="muted">仅添加你有权使用和转发的直播地址。代理会拦截内网地址；跨 CDN 域名请明确填写允许域名。</p></section>
<section class="panel"><h3>自动收集直播源</h3><p class="muted">自动扫描间隔可按天设置；通过公开地址和安全校验后自动审核并导入频道库。</p><div class="grid"><input id="feedname" placeholder="来源名称"><input id="feedurl" placeholder="公开 M3U 列表 URL"><select id="feedregion"><option>全部</option><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select></div><div class="actions"><button onclick="addFeed()">添加收集来源</button><button class="secondary" onclick="collectNow()">立即收集</button></div><div class="grid" style="margin-top:14px;align-items:end"><div><label for="intervalDays" class="muted">自动扫描间隔（天，1–365）</label><input id="intervalDays" type="number" min="1" max="365" step="1" value="1"></div><div><button class="secondary" onclick="saveCollectorSettings()">保存扫描间隔</button></div></div><div id="collectorStatus" class="muted" style="margin-top:14px;padding:12px;background:#101a28;border-radius:8px">正在读取扫描状态…</div><div id="feeds" class="muted" style="margin-top:12px">收集来源加载中…</div><p class="muted">运行状态每 5 秒自动刷新；手动扫描与定时扫描共用同一任务，避免重复运行。每次扫描依次执行公开网页/GitHub 发现、来源抓取、候选清单检测、媒体分片检测；连续失败 3 次自动停用，恢复后自动启用。</p></section>
<section class="panel"><h3>频道列表</h3><div id="summary" class="muted">正在加载…</div><div style="overflow:auto"><table><thead><tr><th>频道</th><th>地区</th><th>状态</th><th class="hide-mobile">耗时/分辨率</th><th>操作</th></tr></thead><tbody id="rows"></tbody></table></div><div class="actions"><a href="/playlist.m3u?mode=direct">直连 M3U</a><a href="/playlist.m3u?mode=proxy">代理 M3U</a></div></section>
<script>
const $=id=>document.getElementById(id);function token(){return localStorage.getItem('hkmtv_token')||''}function saveToken(){localStorage.setItem('hkmtv_token',$('token').value);load()}$('token').value=token();
async function api(path,method='GET',body){let r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':token()},body:body?JSON.stringify(body):undefined});let d=await r.json().catch(()=>({detail:r.statusText}));if(!r.ok)throw Error(d.detail||r.statusText);return d}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load(){try{let a=await api('/api/sources');$('summary').textContent='共 '+a.length+' 个频道；只有“分片可访问”频道会进入 M3U。';$('rows').innerHTML=a.map(s=>'<tr><td>'+esc(s.name)+'</td><td>'+esc(s.region)+'</td><td class="'+(s.status==='分片可访问'?'ok':s.status==='连续失败停用'?'bad':s.status==='检测失败'?'bad':'unknown')+'">'+esc(s.status)+'</td><td class="hide-mobile">'+(s.latency_ms??'-')+' ms / '+esc(s.resolution||'-')+' / 连败 '+(s.failure_count||0)+'</td><td><button class="secondary" onclick="checkOne('+s.id+')">检测</button> <button class="danger" onclick="del('+s.id+')">删除</button></td></tr>').join('')||'<tr><td colspan="5">尚未添加频道。不会预置未经验证的直播地址。</td></tr>'}catch(e){$('summary').textContent=e.message}}
async function loadProbeSettings(){try{let d=await api('/api/settings');$('probeTimeout').value=d.timeout_seconds;$('probeRetries').value=d.retries;$('probeDelay').value=d.retry_delay_ms;$('failureThreshold').value=d.failure_threshold}catch(e){console.error(e)}}
async function saveProbeSettings(){try{let p={timeout_seconds:Number($('probeTimeout').value),retries:Number($('probeRetries').value),retry_delay_ms:Number($('probeDelay').value),failure_threshold:Number($('failureThreshold').value)};let d=await api('/api/settings','POST',p);$('probeTimeout').value=d.timeout_seconds;$('probeRetries').value=d.retries;$('probeDelay').value=d.retry_delay_ms;$('failureThreshold').value=d.failure_threshold;alert('探测策略已保存')}catch(e){alert(e.message)}}
async function applyBulkHeaders(){try{let p={};if($('bulkUA').value.trim())p.user_agent=$('bulkUA').value;if($('bulkReferer').value.trim())p.referer=$('bulkReferer').value;if(!Object.keys(p).length)throw Error('请至少填写一个请求头');let d=await api('/api/sources/bulk-headers','POST',p);alert('已更新 '+d.updated+' 个频道的请求头')}catch(e){alert(e.message)}}
async function addSource(){try{await api('/api/sources','POST',{name:$('name').value,region:$('region').value,url:$('url').value,logo:$('logo').value,user_agent:$('ua').value,referer:$('referer').value,allowed_hosts:$('hosts').value});['name','url','logo','ua','referer','hosts'].forEach(x=>$(x).value='');await load()}catch(e){alert(e.message)}}
async function checkOne(id){try{await api('/api/sources/'+id+'/check','POST');await load()}catch(e){alert(e.message)}}
async function checkAll(){try{let d=await api('/api/check-all','POST');alert('检测完成：'+d.total+' 个频道；分片可访问 '+d.available+' 个，失败 '+d.failed+' 个，自动停用 '+d.auto_disabled+' 个');await load()}catch(e){alert(e.message)}}
async function del(id){if(!confirm('确定删除这个频道？'))return;try{await api('/api/sources/'+id,'DELETE');await load()}catch(e){alert(e.message)}}

async function loadCollector(){try{let fs=await api('/api/collector/feeds');$('feeds').innerHTML=fs.map(f=>'<div>'+esc(f.name)+'（'+esc(f.region)+'） · 自动导入 '+f.last_count+' 条 · '+esc(f.last_error||f.last_run||'尚未运行')+' <button class="danger" style="width:auto" onclick="delFeed('+f.id+')">删除</button></div>').join('')||'尚未添加来源'}catch(e){$('feeds').textContent=e.message}}
async function loadCollectorSettings(){try{let d=await api('/api/collector/settings');$('intervalDays').value=d.interval_days}catch(e){$('collectorStatus').textContent=e.message}}
function fmtTime(v){if(!v)return '暂无';try{return new Date(v).toLocaleString()}catch(e){return v}}
async function loadCollectorStatus(){try{let d=await api('/api/collector/status');let html='<b>运行状态：</b> '+(d.running?'<span class="ok">● 正在运行</span>':'<span class="unknown">● 空闲，等待下次扫描</span>')+'<br><b>当前阶段：</b> '+esc(d.stage||'空闲')+'<br><b>扫描间隔：</b> '+d.interval_days+' 天<br><b>开始时间：</b> '+fmtTime(d.started_at)+'<br><b>最近完成：</b> '+fmtTime(d.finished_at)+'<br><b>下次自动扫描：</b> '+fmtTime(d.next_run);if(d.last_result)html+='<br><b>上次结果：</b> 新发现 '+((d.last_result.discovery||{}).discovered||0)+' 个地址，新增来源 '+((d.last_result.discovery||{}).new_sources||0)+' 个；扫描 '+d.last_result.feeds+' 个来源；候选清单检测 '+(d.last_result.checked||0)+' 个，通过 '+(d.last_result.available||0)+' 个；第三层分片检测 '+((d.last_result.health_check||{}).total||0)+' 个，通过 '+((d.last_result.health_check||{}).available||0)+' 个，失败 '+((d.last_result.health_check||{}).failed||0)+' 个，自动停用 '+((d.last_result.health_check||{}).auto_disabled||0)+' 个；自动导入 '+d.last_result.added+' 个频道';if(d.last_error)html+='<br><span class="bad"><b>任务错误：</b> '+esc(d.last_error)+'</span>';$('collectorStatus').innerHTML=html}catch(e){$('collectorStatus').textContent=e.message}}
async function saveCollectorSettings(){try{let days=Number($('intervalDays').value);if(!Number.isInteger(days)||days<1||days>365)throw Error('请输入 1 至 365 的整数天');await api('/api/collector/settings','POST',{interval_days:days});await loadCollectorStatus();alert('自动扫描间隔已保存：每 '+days+' 天')}catch(e){alert(e.message)}}
async function addFeed(){try{await api('/api/collector/feeds','POST',{name:$('feedname').value,url:$('feedurl').value,region:$('feedregion').value});$('feedname').value='';$('feedurl').value='';await loadCollector()}catch(e){alert(e.message)}}
async function delFeed(id){if(!confirm('删除收集来源？'))return;try{await api('/api/collector/feeds/'+id,'DELETE');await loadCollector()}catch(e){alert(e.message)}}
async function collectNow(){try{let d=await api('/api/collector/run','POST');alert('扫描与检测完成：候选清单检测 '+(d.checked||0)+' 个；第三层分片检测 '+((d.health_check||{}).total||0)+' 个，通过 '+((d.health_check||{}).available||0)+' 个，失败 '+((d.health_check||{}).failed||0)+' 个，自动停用 '+((d.health_check||{}).auto_disabled||0)+' 个；自动导入 '+d.added+' 个频道');await loadCollector();await load();await loadCollectorStatus()}catch(e){alert(e.message)}}
load();loadCollector();loadCollectorSettings();loadCollectorStatus();loadProbeSettings();setInterval(loadCollectorStatus,5000);
</script></body></html>"""
