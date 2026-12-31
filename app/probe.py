"""HLS media probing primitives, independent from application persistence."""
import asyncio
import httpx
from urllib.parse import urljoin, urlparse

def probe_config(probe_setting_fn):
    return {
        "timeout_seconds": max(2,min(60,probe_setting_fn("probe_timeout_seconds",8))),
        "retries": max(0,min(5,probe_setting_fn("probe_retries",2))),
        "retry_delay_ms": max(0,min(5000,probe_setting_fn("probe_retry_delay_ms",500))),
        "failure_threshold": max(1,min(20,probe_setting_fn("failure_threshold",3))),
        "segment_samples": max(1,min(5,probe_setting_fn("probe_segment_samples",1))),
    }

async def probe_media_segment(url,hosts,headers,config_fn,allow_public_host_fn,validate_url_fn):
    cfg=config_fn()
    last_error=None
    for attempt in range(cfg["retries"]+1):
        current=url
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(cfg["timeout_seconds"]),follow_redirects=False,trust_env=False) as client:
                for _ in range(5):
                    host=(urlparse(current).hostname or "").lower().rstrip(".")
                    if host: allow_public_host_fn(host,hosts)
                    validate_url_fn(current,hosts)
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

async def probe_hls_segment(source,playlist_text,playlist_url,hosts,headers,config_fn,allow_public_host_fn,fetch_playlist_child_fn,probe_media_segment_fn):
    def media_uris(text,base_url):
        return [urljoin(base_url,line.strip()) for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")]
    targets=media_uris(playlist_text,playlist_url)
    if not targets: raise ValueError("播放清单没有媒体分片地址")
    if urlparse(targets[0]).path.lower().endswith(".m3u8"):
        child_text,child_url=await fetch_playlist_child_fn(targets[0],hosts,headers)
        if not child_text.lstrip().startswith("#EXTM3U"): raise ValueError("HLS 子清单格式无效")
        targets=media_uris(child_text,child_url)
        if not targets: raise ValueError("HLS 子清单没有媒体分片")
    sample_count=min(len(targets),config_fn()["segment_samples"])
    for target in targets[:sample_count]:
        host=(urlparse(target).hostname or "").lower().rstrip(".")
        if host: allow_public_host_fn(host,hosts)
        await probe_media_segment_fn(target,hosts,headers)
    return "分片可访问（已抽查"+str(sample_count)+"个）"
