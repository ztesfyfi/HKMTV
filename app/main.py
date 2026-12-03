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
        created_at TEXT NOT NULL)""")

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
async def check_one(sid):
    s=get_source(sid); start=time.monotonic()
    try:
        data,h,final_url,status=await upstream_bytes(s["url"],set(s["allowed_hosts"]),headers_for(s))
        txt=data.decode("utf-8-sig",errors="replace")
        if not txt.lstrip().startswith("#EXTM3U"): raise ValueError("响应不是有效的 M3U8 播放列表")
        m=re.search(r"RESOLUTION=(\d+x\d+)",txt); res=m.group(1) if m else ("多码率" if "BANDWIDTH=" in txt else "")
        ms=int((time.monotonic()-start)*1000)
        with db() as c: c.execute("UPDATE sources SET status='清单可访问',status_code=?,latency_ms=?,resolution=?,last_check=?,last_error='' WHERE id=?",(status,ms,res,now(),sid))
        return {"id":sid,"status":"清单可访问","latency_ms":ms,"resolution":res}
    except Exception as e:
        ms=int((time.monotonic()-start)*1000); msg=str(e)[:500]
        with db() as c: c.execute("UPDATE sources SET status='不可用',latency_ms=?,last_check=?,last_error=? WHERE id=?",(ms,now(),msg,sid))
        return {"id":sid,"status":"不可用","error":msg}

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

async def collector_scheduler():
    while True:
        await asyncio.sleep(6*60*60)
        try: await collect_all()
        except Exception: pass

@asynccontextmanager
async def lifespan(app):
    init_db(); init_collector_db()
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

@app.post("/api/collector/run")
async def run_collector(authorization:str|None=Header(default=None),x_admin_token:str|None=Header(default=None)):
    admin(authorization,x_admin_token)
    return await collect_all()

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
    with db() as c: ids=[r[0] for r in c.execute("SELECT id FROM sources WHERE enabled=1").fetchall()]
    results=await asyncio.gather(*(check_one(i) for i in ids))
    return {"total":len(results),"results":results}
@app.get("/playlist.m3u",response_class=PlainTextResponse)
def playlist(mode:str=Query(default="direct",pattern="^(direct|proxy)$")):
    with db() as c: rows=c.execute("SELECT * FROM sources WHERE enabled=1 AND status='清单可访问' ORDER BY region,name").fetchall()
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
<section class="panel"><h3>添加频道</h3><div class="grid"><input id="name" placeholder="频道名称"><select id="region"><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select><input id="url" placeholder="官方 HLS/M3U8 地址 https://..."><input id="logo" placeholder="台标 URL（可选）"><input id="ua" placeholder="User-Agent（可选）"><input id="referer" placeholder="Referer（可选）"><input id="hosts" placeholder="额外允许域名，逗号分隔"></div><div class="actions"><button onclick="addSource()">添加频道</button></div><p class="muted">仅添加你有权使用和转发的直播地址。代理会拦截内网地址；跨 CDN 域名请明确填写允许域名。</p></section>
<section class="panel"><h3>自动收集直播源</h3><p class="muted">添加公开 M3U/M3U8 目录。系统每 6 小时自动扫描，也可手动扫描。收集中国大陆、香港、澳门、台湾频道；新源先进入待审核列表，不会直接发布到播放订阅。</p><div class="grid"><input id="feedname" placeholder="来源名称"><input id="feedurl" placeholder="公开 M3U 列表 URL"><select id="feedregion"><option>全部</option><option>中国大陆</option><option>香港</option><option>澳门</option><option>台湾</option></select></div><div class="actions"><button onclick="addFeed()">添加收集来源</button><button class="secondary" onclick="collectNow()">立即收集</button></div><div id="feeds" class="muted" style="margin-top:12px">收集来源加载中…</div><h4>待审核候选源</h4><div id="candidates" class="muted">候选源加载中…</div></section>
<section class="panel"><h3>频道列表</h3><div id="summary" class="muted">正在加载…</div><div style="overflow:auto"><table><thead><tr><th>频道</th><th>地区</th><th>状态</th><th class="hide-mobile">耗时/分辨率</th><th>操作</th></tr></thead><tbody id="rows"></tbody></table></div><div class="actions"><a href="/playlist.m3u?mode=direct">直连 M3U</a><a href="/playlist.m3u?mode=proxy">代理 M3U</a></div></section>
<script>
const $=id=>document.getElementById(id);function token(){return localStorage.getItem('hkmtv_token')||''}function saveToken(){localStorage.setItem('hkmtv_token',$('token').value);load()}$('token').value=token();
async function api(path,method='GET',body){let r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-Admin-Token':token()},body:body?JSON.stringify(body):undefined});let d=await r.json().catch(()=>({detail:r.statusText}));if(!r.ok)throw Error(d.detail||r.statusText);return d}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load(){try{let a=await api('/api/sources');$('summary').textContent='共 '+a.length+' 个频道；只有“清单可访问”频道会进入 M3U。';$('rows').innerHTML=a.map(s=>'<tr><td>'+esc(s.name)+'</td><td>'+esc(s.region)+'</td><td class="'+(s.status==='清单可访问'?'ok':s.status==='不可用'?'bad':'unknown')+'">'+esc(s.status)+'</td><td class="hide-mobile">'+(s.latency_ms??'-')+' ms / '+esc(s.resolution||'-')+'</td><td><button class="secondary" onclick="checkOne('+s.id+')">检测</button> <button class="danger" onclick="del('+s.id+')">删除</button></td></tr>').join('')||'<tr><td colspan="5">尚未添加频道。不会预置未经验证的直播地址。</td></tr>'}catch(e){$('summary').textContent=e.message}}
async function addSource(){try{await api('/api/sources','POST',{name:$('name').value,region:$('region').value,url:$('url').value,logo:$('logo').value,user_agent:$('ua').value,referer:$('referer').value,allowed_hosts:$('hosts').value});['name','url','logo','ua','referer','hosts'].forEach(x=>$(x).value='');await load()}catch(e){alert(e.message)}}
async function checkOne(id){try{await api('/api/sources/'+id+'/check','POST');await load()}catch(e){alert(e.message)}}
async function checkAll(){try{let d=await api('/api/check-all','POST');alert('检测完成：'+d.total+' 个频道');await load()}catch(e){alert(e.message)}}
async function del(id){if(!confirm('确定删除这个频道？'))return;try{await api('/api/sources/'+id,'DELETE');await load()}catch(e){alert(e.message)}}

async function loadCollector(){try{let fs=await api('/api/collector/feeds');$('feeds').innerHTML=fs.map(f=>'<div>'+esc(f.name)+'（'+esc(f.region)+'） · 新增 '+f.last_count+' · '+esc(f.last_error||f.last_run||'尚未运行')+' <button class="danger" style="width:auto" onclick="delFeed('+f.id+')">删除</button></div>').join('')||'尚未添加来源';let cs=await api('/api/collector/candidates');$('candidates').innerHTML=cs.map(c=>'<div style="padding:8px 0;border-bottom:1px solid #2b3b50">'+esc(c.name)+' · '+esc(c.region)+'<div class="muted">'+esc(c.url)+'</div><button style="width:auto" onclick="approveCandidate('+c.id+')">审核通过并导入</button> <button class="danger" style="width:auto" onclick="rejectCandidate('+c.id+')">忽略</button></div>').join('')||'暂无待审核候选源'}catch(e){$('feeds').textContent=e.message}}
async function addFeed(){try{await api('/api/collector/feeds','POST',{name:$('feedname').value,url:$('feedurl').value,region:$('feedregion').value});$('feedname').value='';$('feedurl').value='';await loadCollector()}catch(e){alert(e.message)}}
async function delFeed(id){if(!confirm('删除收集来源？'))return;try{await api('/api/collector/feeds/'+id,'DELETE');await loadCollector()}catch(e){alert(e.message)}}
async function collectNow(){try{let d=await api('/api/collector/run','POST');alert('扫描完成：新增候选 '+d.added+' 条');await loadCollector()}catch(e){alert(e.message)}}
async function approveCandidate(id){try{await api('/api/collector/candidates/'+id+'/approve','POST');await loadCollector();await load()}catch(e){alert(e.message)}}
async function rejectCandidate(id){try{await api('/api/collector/candidates/'+id+'/reject','POST');await loadCollector()}catch(e){alert(e.message)}}

load();loadCollector();
</script></body></html>"""
