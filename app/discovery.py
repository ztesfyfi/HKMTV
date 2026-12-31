import asyncio, html, json, os, re
from urllib.parse import quote, parse_qs, urlparse
import httpx
from .collector import _db, _now, validate_feed_url, _load_region_rules, _region as _detect_region

UA = {"User-Agent": "HKMTV-Discovery/1.0", "Accept": "application/vnd.github+json,text/html,*/*"}
QUERIES = [
    ("香港 IPTV M3U 播放列表", "香港"),
    ("澳门 IPTV M3U 播放列表", "澳门"),
    ("台湾 IPTV M3U 播放列表", "台湾"),
    ("中国大陆 IPTV M3U 播放列表", "中国大陆"),
]

def _region(text):
    # Share collector's built-in heuristics and persisted keyword overrides.
    return _detect_region("", text, _load_region_rules()) or "全部"

def _search_links(page):
    found = set()
    for raw in re.findall(r'class="result__a"[^>]*href="([^"]+)"', page, re.I):
        raw = html.unescape(raw)
        p = urlparse(raw)
        if "duckduckgo.com" in (p.hostname or ""):
            raw = parse_qs(p.query).get("uddg", [raw])[0]
        if raw.startswith(("https://", "http://")):
            found.add(raw)
    return found

async def discover_public_sources():
    discovered = {}
    errors = []
    timeout = httpx.Timeout(15.0, connect=8.0)
    github_headers = dict(UA)
    github_token = os.getenv("GITHUB_TOKEN", "").strip()
    if github_token:
        github_headers["Authorization"] = "Bearer " + github_token
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False, headers=UA) as client:
        # Search engine discovery: only keep public result pages or direct playlist URLs.
        for query, region in QUERIES:
            try:
                resp = await client.get("https://html.duckduckgo.com/html/", params={"q": query + " filetype:m3u OR playlist"})
                resp.raise_for_status()
                page = resp.text
                for url in _search_links(page):
                    p = urlparse(url)
                    if p.scheme not in ("http", "https") or not p.hostname:
                        continue
                    path = p.path.lower()
                    if path.endswith((".m3u", ".m3u8")) or any(x in (p.hostname + path).lower() for x in ("iptv", "playlist", "github.com", "gitlab.com")):
                        try:
                            validate_feed_url(url)
                            detected_region = _region((p.hostname or "") + " " + p.path + " " + url)
                            discovered[url] = ("网页发现：" + (p.hostname or "公开来源"), url,
                                               detected_region if detected_region != "全部" else region)
                        except Exception:
                            continue
            except Exception as exc:
                errors.append("网页搜索：" + str(exc)[:160])

        # GitHub repository search, then inspect repository trees for actual playlist files.
        try:
            resp = await client.get("https://api.github.com/search/repositories",
                                    params={"q": "iptv m3u playlist", "sort": "updated", "per_page": 15}, headers=github_headers)
            resp.raise_for_status()
            repos = resp.json().get("items", [])
        except Exception as exc:
            repos = []
            errors.append("GitHub 仓库搜索：" + str(exc)[:160])

        for repo in repos[:12]:
            full = repo.get("full_name", "")
            branch = repo.get("default_branch") or "main"
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", full):
                continue
            try:
                tree_url = "https://api.github.com/repos/" + full + "/git/trees/" + quote(branch, safe="") + "?recursive=1"
                tr = await client.get(tree_url, headers=github_headers)
                tr.raise_for_status()
                tree = tr.json().get("tree", [])
                count = 0
                for node in tree:
                    path = node.get("path", "")
                    low = path.lower()
                    if node.get("type") != "blob" or not low.endswith((".m3u", ".m3u8")):
                        continue
                    if not any(k in low for k in ("playlist", "iptv", "country", "countries", "tv")):
                        continue
                    raw = "https://raw.githubusercontent.com/" + full + "/" + quote(branch, safe="") + "/" + quote(path, safe="/")
                    try:
                        validate_feed_url(raw)
                    except Exception:
                        continue
                    reg = _region(full + " " + path + " " + (repo.get("description") or ""))
                    name = "GitHub发现：" + full + "/" + path[:100]
                    discovered[raw] = (name[:160], raw, reg)
                    count += 1
                    if count >= 20: break
            except Exception as exc:
                errors.append("GitHub仓库 " + full + "：" + str(exc)[:120])

    inserted = 0
    with _db() as c:
        for name, url, region in discovered.values():
            try:
                validate_feed_url(url)
                cur = c.execute("""INSERT OR IGNORE INTO collection_feeds
                    (name,url,region,enabled,last_run,last_count,last_error,created_at,source_type)
                    VALUES(?,?,?,1,'',0,'',?,'discovery')""", (name, url, region, _now()))
                inserted += cur.rowcount
            except Exception:
                continue
    return {"discovered": len(discovered), "new_sources": inserted, "errors": errors[:10]}
