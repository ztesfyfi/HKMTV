"""Streaming proxy implementation; dependencies are injected by the application."""
import httpx
from urllib.parse import urljoin
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

async def stream_response(target,hosts,headers,range_header=None,on_close=None,timeout=12,allow_public_url_fn=None):
    client=httpx.AsyncClient(timeout=timeout,follow_redirects=False,trust_env=False)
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
            allow_public_url_fn(current,hosts)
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

