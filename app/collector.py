import asyncio, ipaddress, json, os, re, socket, sqlite3, time
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
import httpx

DB_PATH = os.getenv("DATABASE_PATH", "/data/hkmtv.db")
TIMEOUT = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "12"))
MAX_FEED_BYTES = 8 * 1024 * 1024
REGIONS = {"中国大陆", "香港", "澳门", "台湾"}

# Built-in public discovery sources; website directories are parsed for M3U links.
DEFAULT_FEEDS = [
    ("iptv.hacks.tools 目录", "https://iptv.hacks.tools/", "全部"),
    ("iptv-org 中国大陆", "https://iptv-org.github.io/iptv/countries/cn.m3u", "中国大陆"),
    ("iptv-org 香港", "https://iptv-org.github.io/iptv/countries/hk.m3u", "香港"),
    ("iptv-org 澳门", "https://iptv-org.github.io/iptv/countries/mo.m3u", "澳门"),
    ("iptv-org 台湾", "https://iptv-org.github.io/iptv/countries/tw.m3u", "台湾"),
    ("Nexonic IPTV 中国大陆", "https://nexonic-technologies.github.io/nexonic-iptv/playlists/countries/cn.m3u", "中国大陆"),
    ("Nexonic IPTV 香港", "https://nexonic-technologies.github.io/nexonic-iptv/playlists/countries/hk.m3u", "香港"),
    ("Nexonic IPTV 台湾", "https://nexonic-technologies.github.io/nexonic-iptv/playlists/countries/tw.m3u", "台湾"),
    ("Free-TV IPTV 全球列表", "https://raw.githubusercontent.com/Free-TV/IPTV/master/playlist.m3u8", "全部"),
    ("Doubo 中国大陆", "https://cdn.jsdelivr.net/gh/streamline-iptv/iptv-playlists@dist/countries/cn.m3u", "中国大陆"),
    ("Doubo 香港", "https://cdn.jsdelivr.net/gh/streamline-iptv/iptv-playlists@dist/countries/hk.m3u", "香港"),
    ("Doubo 台湾", "https://cdn.jsdelivr.net/gh/streamline-iptv/iptv-playlists@dist/countries/tw.m3u", "台湾"),
    ("PublicM3U 来源目录", "https://publicm3u.com/resources/", "全部"),
    ("CS3306 IPTV-Sources 多源聚合", "https://raw.githubusercontent.com/cs3306/IPTV-Sources/main/data/output/iptv_collection.m3u", "全部"),
    ("Guovin IPTV-API IPv4", "https://raw.githubusercontent.com/Guovin/iptv-api/gd/output/ipv4/result.m3u", "全部"),
    ("fanmingming 综合频道", "https://raw.githubusercontent.com/fanmingming/live/main/tv/m3u/index.m3u", "全部"),
    ("vbskycn IPv4 直播源", "https://raw.githubusercontent.com/vbskycn/iptv/master/tv/iptv4.m3u", "全部"),
    ("YueChan APTV", "https://raw.githubusercontent.com/YueChan/Live/main/APTV.m3u", "全部"),
    ("YanG-1989 聚合源", "https://raw.githubusercontent.com/YanG-1989/m3u/main/Gather.m3u", "全部"),
    ("cupid940322 中国频道", "https://raw.githubusercontent.com/cupid940322/iptv-playlist/main/china.m3u8", "中国大陆"),
    ("ralph2009 每日清洗源", "https://cdn.jsdelivr.net/gh/ralph2009/live@main/output/live.m3u", "全部"),
]

def _db():
    c = sqlite3.connect(DB_PATH, timeout=5.0)
    c.execute("PRAGMA busy_timeout=5000")
    c.row_factory = sqlite3.Row
    return c

def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def _load_region_rules():
    try:
        with _db() as c:
            return [(r["keyword"].casefold(), r["region"]) for r in c.execute(
                "SELECT keyword,region FROM region_keyword_rules ORDER BY priority,id"
            ).fetchall()]
    except sqlite3.Error:
        return []

def _public_host(host):
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("禁止访问非公网地址")
        return
    except ValueError as exc:
        if "禁止访问" in str(exc):
            raise
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("域名解析失败")
    ips = {r[4][0] for r in records}
    if not ips or any(not ipaddress.ip_address(x).is_global for x in ips):
        raise ValueError("来源域名解析到非公网地址")

def validate_feed_url(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError("来源只允许不含账号密码的 HTTP/HTTPS URL")
    _public_host(p.hostname)
    return url

def _region(info, name, rules=None):
    text = (info + " " + name).casefold()
    for keyword, region in (rules if rules is not None else _load_region_rules()):
        if keyword and keyword in text:
            return region
    if re.search(r"香港|hong\s*kong|\bhk\b|tvg-country=\"?hk", text):
        return "香港"
    if re.search(r"澳门|澳門|macau|macao|\bmo\b|tvg-country=\"?mo", text):
        return "澳门"
    if re.search(r"台湾|臺灣|taiwan|\btw\b|tvg-country=\"?tw", text):
        return "台湾"
    if re.search(r"中国大陆|中國大陸|中国|中國|china|\bcn\b|tvg-country=\"?cn", text):
        return "中国大陆"
    if re.search(r"央视|中央电视台|cctv[- ]?\d|cgtn|北京卫视|东方卫视|湖南卫视|浙江卫视|江苏卫视|广东卫视|深圳卫视|山东卫视|河南卫视|四川卫视|辽宁卫视|安徽卫视|江西卫视|湖北卫视|东南卫视|天津卫视|重庆卫视|黑龙江卫视|吉林卫视|河北卫视|山西卫视|陕西卫视|甘肃卫视|青海卫视|宁夏卫视|新疆卫视|内蒙古卫视|云南卫视|贵州卫视|广西卫视|海南卫视|西藏卫视", text):
        return "中国大陆"
    return None

def parse_m3u(text, only_region=None, fallback_region=None):
    # Only parse confirmed M3U documents; stream URLs themselves need not have
    # a playlist extension (many providers use /live/<id> or tokenized paths).
    if not text.lstrip().startswith("#EXTM3U"):
        return []
    entries, info, name = [], "", ""
    region_rules = _load_region_rules()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#EXTINF"):
            info = line
            name = line.split(",", 1)[1].strip() if "," in line else ""
        elif not line.startswith("#"):
            p = urlparse(line)
            if p.scheme in ("http", "https") and p.hostname and not p.username and not p.password:
                region = _region(info, name, region_rules) or (fallback_region if fallback_region in REGIONS else (only_region if only_region and only_region != "全部" else None))
                if region and (not only_region or only_region == "全部" or region == only_region):
                    logo = re.search(r'tvg-logo="([^"]*)"', info)
                    entries.append({"name": (name or p.hostname)[:80], "region": region,
                                    "url": line, "logo": logo.group(1)[:2048] if logo else ""})
            info, name = "", ""
    # Deduplicate by stream URL while preserving the first channel metadata.
    unique = {}
    for item in entries:
        unique.setdefault(item["url"], item)
    return list(unique.values())

def extract_playlist_links(page, base_url):
    # Extract static public playlist links; never execute third-party scripts.
    found = set()
    for raw in re.findall(r'''(?:href|src|data-url)\s*=\s*["']([^"']+)["']''', page, re.I):
        target = urljoin(base_url, raw.strip())
        p = urlparse(target)
        if p.scheme in ("http", "https") and p.hostname and re.search(r"\.m3u8?(?:$|[?#])", p.path + ("?" + p.query if p.query else ""), re.I):
            found.add(target)
    for raw in re.findall(r'''https?://[^\s"'<>]+?\.m3u8?(?:\?[^\s"'<>]*)?''', page, re.I):
        target = raw.rstrip("),;]")
        if urlparse(target).hostname:
            found.add(target)
    return sorted(found)[:30]

def init_collector_db():
    with _db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("""CREATE TABLE IF NOT EXISTS collection_feeds(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL UNIQUE,
            region TEXT NOT NULL DEFAULT '全部', enabled INTEGER NOT NULL DEFAULT 1,
            last_run TEXT DEFAULT '', last_count INTEGER NOT NULL DEFAULT 0,
            last_error TEXT DEFAULT '', created_at TEXT NOT NULL,
            source_type TEXT NOT NULL DEFAULT 'fixed')""")
        feed_cols={r[1] for r in c.execute("PRAGMA table_info(collection_feeds)").fetchall()}
        if "source_type" not in feed_cols:
            c.execute("ALTER TABLE collection_feeds ADD COLUMN source_type TEXT NOT NULL DEFAULT 'fixed'")
        if "failure_count" not in feed_cols:
            c.execute("ALTER TABLE collection_feeds ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0")
        if "auto_disabled" not in feed_cols:
            c.execute("ALTER TABLE collection_feeds ADD COLUMN auto_disabled INTEGER NOT NULL DEFAULT 0")
        # Older releases stored discovered feeds without a type marker.
        c.execute("UPDATE collection_feeds SET source_type='discovery' WHERE name LIKE '网页发现：%' OR name LIKE 'GitHub发现：%'")
        c.execute("""CREATE TABLE IF NOT EXISTS region_keyword_rules(
            id INTEGER PRIMARY KEY AUTOINCREMENT, keyword TEXT NOT NULL UNIQUE,
            region TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0)""")
        c.execute("""CREATE TABLE IF NOT EXISTS collected_candidates(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, region TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE, logo TEXT DEFAULT '', feed_id INTEGER,
            status TEXT NOT NULL DEFAULT '待审核', created_at TEXT NOT NULL,
            FOREIGN KEY(feed_id) REFERENCES collection_feeds(id))""")
        # Add built-in sources without overwriting or deleting user-added feeds.
        for name, url, region in DEFAULT_FEEDS:
            try:
                # Built-in URLs are static configuration; defer DNS/public-host
                # validation until fetch time so transient DNS outages do not
                # silently omit a source from the management list.
                c.execute("""INSERT OR IGNORE INTO collection_feeds
                    (name,url,region,enabled,created_at,source_type) VALUES(?,?,?,1,?,'fixed')""",
                    (name, url, region, _now()))
            except sqlite3.Error:
                continue

async def _fetch_feed(url):
    current = validate_feed_url(url)
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, trust_env=False) as client:
        for _ in range(4):
            validate_feed_url(current)
            async with client.stream("GET", current, headers={"User-Agent": "HKMTV-Collector/1.0", "Accept": "application/x-mpegURL,text/plain,*/*"}) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("location")
                    if not loc:
                        raise ValueError("来源重定向缺少 Location")
                    current = urljoin(current, loc)
                    continue
                r.raise_for_status()
                chunks, total = [], 0
                async for chunk in r.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_FEED_BYTES:
                        raise ValueError("来源列表超过 8MB 限制")
                    chunks.append(chunk)
                return b"".join(chunks).decode("utf-8-sig", errors="replace")
    raise ValueError("来源重定向次数过多")

async def collect_feed(feed_id):
    with _db() as c:
        feed = c.execute("SELECT * FROM collection_feeds WHERE id=? AND enabled=1", (feed_id,)).fetchone()
    if not feed:
        return {"feed_id": feed_id, "added": 0, "error": "来源不存在或已停用"}
    try:
        text = await _fetch_feed(feed["url"])
        if text.lstrip().startswith("#EXTM3U"):
            items = parse_m3u(text, None if feed["region"] == "全部" else feed["region"])
        else:
            # Directory pages (e.g. source indexes) are searched for linked M3U files.
            items = []
            for link in extract_playlist_links(text, feed["url"]):
                try:
                    body = await _fetch_feed(link)
                    if body.lstrip().startswith("#EXTM3U"):
                        items.extend(parse_m3u(body, None if feed["region"] == "全部" else feed["region"]))
                except Exception:
                    continue
            unique = {}
            for item in items:
                unique.setdefault(item["url"], item)
            items = list(unique.values())
        added = 0
        with _db() as c:
            for item in items:
                try:
                    host = urlparse(item["url"]).hostname
                    _public_host(host)
                    hosts = sorted({host.lower().rstrip(".")})
                    # Automatically review and import only public HTTP(S) playlist URLs.
                    validate_feed_url(item["url"])
                    cur = c.execute("""INSERT OR IGNORE INTO collected_candidates
                        (name,region,url,logo,feed_id,status,created_at) VALUES(?,?,?,?,?,'待检测',?)""",
                        (item["name"], item["region"], item["url"], item["logo"], feed_id, _now()))
                    if cur.rowcount:
                        added += 1
                    else:
                        retry = c.execute("UPDATE collected_candidates SET status='待检测',feed_id=? WHERE url=? AND status='检测失败'",(feed_id,item["url"]))
                        if retry.rowcount:
                            added += 1
                except (ValueError, TypeError):
                    continue
            c.execute("UPDATE collection_feeds SET last_run=?,last_count=?,last_error='',failure_count=0,auto_disabled=0 WHERE id=?",
                      (_now(), added, feed_id))
        return {"feed_id": feed_id, "found": len(items), "added": added}
    except Exception as exc:
        message = str(exc)[:500]
        with _db() as c:
            c.execute("""UPDATE collection_feeds SET last_run=?,last_count=0,last_error=?,
                failure_count=failure_count+1,
                auto_disabled=CASE WHEN failure_count+1>=5 THEN 1 ELSE auto_disabled END,
                enabled=CASE WHEN failure_count+1>=5 THEN 0 ELSE enabled END
                WHERE id=?""",(_now(), message, feed_id))
        return {"feed_id": feed_id, "added": 0, "error": message}

async def verify_and_import_candidates(feed_ids=None):
    with _db() as c:
        if feed_ids is None:
            pending = c.execute("SELECT * FROM collected_candidates WHERE status IN ('待检测','待审核') ORDER BY id").fetchall()
        elif not feed_ids:
            pending = []
        else:
            marks = ",".join("?" for _ in feed_ids)
            pending = c.execute(
                "SELECT * FROM collected_candidates WHERE status IN ('待检测','待审核') AND feed_id IN (" + marks + ") ORDER BY id",
                tuple(feed_ids),
            ).fetchall()
    checked = available = failed = added = 0
    for item in pending:
        checked += 1
        try:
            validate_feed_url(item["url"])
            body = await _fetch_feed(item["url"])
            if not body.lstrip().startswith("#EXTM3U"):
                raise ValueError("响应不是有效的 M3U/M3U8 播放清单")
            host = urlparse(item["url"]).hostname
            _public_host(host)
            hosts = sorted({host.lower().rstrip(".")})
            with _db() as c:
                exists = c.execute("SELECT id FROM sources WHERE url=?", (item["url"],)).fetchone()
                if not exists:
                    cur = c.execute("""INSERT OR IGNORE INTO sources
                        (name,region,url,logo,allowed_hosts,enabled,status,created_at)
                        VALUES(?,?,?,?,?,1,'清单可访问',?)""",
                        (item["name"], item["region"], item["url"], item["logo"],
                         json.dumps(hosts, ensure_ascii=False), _now()))
                    added += cur.rowcount
                c.execute("UPDATE collected_candidates SET status='已导入' WHERE id=?", (item["id"],))
            available += 1
        except Exception as exc:
            with _db() as c:
                c.execute("UPDATE collected_candidates SET status='检测失败' WHERE id=?", (item["id"],))
            failed += 1
    return {"checked": checked, "available": available, "failed": failed, "added": added}


def discovery_result_status(discovery, skipped=False):
    result=dict(discovery or {})
    if skipped:
        result.update({"skipped":True,"status":"skipped","reason":result.get("reason") or "本次未执行自动发现"})
        return result
    errors=result.get("errors") or []
    count=int(result.get("discovered") or 0)
    result.update({
        "skipped":False,
        "status":"failed" if errors and count==0 else ("partial" if errors else "completed"),
        "reason":"；".join(str(error) for error in errors[:3]) if errors else "",
    })
    return result

COLLECTION_FEED_CONCURRENCY=4

async def collect_all(progress_callback=None, mode="all"):
    discovery = discovery_result_status(
        {"discovered":0,"new_sources":0,"reason":"本次选择只运行固定来源，未执行网页和 GitHub 发现"},
        skipped=True,
    ) if mode == "fixed" else None
    if mode != "fixed":
        if progress_callback: progress_callback("第二层：搜索公开网页与 GitHub 仓库")
        from .discovery import discover_public_sources
        discovery = discovery_result_status(await discover_public_sources())
    with _db() as c:
        if mode == "fixed":
            ids = [r[0] for r in c.execute("SELECT id FROM collection_feeds WHERE enabled=1 AND source_type='fixed'").fetchall()]
        else:
            ids = [r[0] for r in c.execute("SELECT id FROM collection_feeds WHERE enabled=1").fetchall()]
    if progress_callback: progress_callback("扫描固定来源与新发现来源")
    semaphore=asyncio.Semaphore(COLLECTION_FEED_CONCURRENCY)
    async def collect_bounded(feed_id):
        async with semaphore:
            return await collect_feed(feed_id)
    results = await asyncio.gather(*(collect_bounded(feed_id) for feed_id in ids))
    if progress_callback: progress_callback("检测可用性并自动导入")
    verification = await verify_and_import_candidates(feed_ids=ids if mode == "fixed" else None)
    return {"feeds": len(results), "discovery": discovery, **verification, "results": results}
