#!/usr/bin/env python3
"""GHOSTNET local server. Python 3 standard library only.

Run:  python3 ghostnet_server.py [port]      (default port 8080)
Then GHOSTNET opens at http://127.0.0.1:8080

It serves ghostnet.html and a /proxy endpoint that fetches pages for you and
removes the headers (X-Frame-Options, CSP frame-ancestors) that stop sites
from loading inside the viewer. It only listens on your own machine.
"""
import gzip, ipaddress, os, socket, sys, threading, webbrowser, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
MAX = 20 * 1024 * 1024
DROP = {"x-frame-options", "content-security-policy", "content-security-policy-report-only",
        "content-length", "content-encoding", "transfer-encoding", "connection",
        "strict-transport-security", "set-cookie", "keep-alive"}

INJECT = b"""<script>(function(){
function go(u){parent.postMessage({gn:1,url:u},'*')}
document.addEventListener('click',function(e){
 var a=e.target.closest&&e.target.closest('a[href]');if(!a)return;
 var h=a.getAttribute('href');if(!h||/^(javascript|mailto|tel):/i.test(h))return;
 e.preventDefault();
 if(h.charAt(0)==='#'){var el=document.getElementById(h.slice(1))||document.getElementsByName(h.slice(1))[0];if(el)el.scrollIntoView();return}
 try{go(new URL(h,document.baseURI).href)}catch(x){}
},true);
document.addEventListener('submit',function(e){
 var f=e.target;if((f.method||'get').toLowerCase()!=='get')return;e.preventDefault();
 try{var u=new URL(f.getAttribute('action')||'',document.baseURI);
 new FormData(f).forEach(function(v,k){if(typeof v==='string')u.searchParams.set(k,v)});go(u.href)}catch(x){}
},true);
})();</script>"""


def is_private(host):
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except Exception:
        return True
    return False


class NoRedirectCheck(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if is_private(urlparse(newurl).hostname or ""):
            raise HTTPError(newurl, 403, "redirect to private address blocked", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = build_opener(NoRedirectCheck)


def err_page(title, detail):
    body = ("<style>body{background:#020804;color:#33ff66;font:15px Consolas,monospace;padding:28px}"
            ".d{color:#1c9940}</style><h1>[!!] %s</h1><p class=d>%s</p>" % (title, detail))
    return body.encode()


class H(BaseHTTPRequestHandler):
    server_version = "ghostnet/1.0"

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            return self.send(403, b"forbidden")
        u = urlparse(self.path)
        if u.path == "/ping":
            return self.send(200, b"ghostnet", "text/plain")
        if u.path in ("/", "/ghostnet.html"):
            try:
                with open(os.path.join(HERE, "ghostnet.html"), "rb") as f:
                    return self.send(200, f.read())
            except OSError:
                return self.send(500, err_page("ghostnet.html missing", "Keep ghostnet.html in the same folder as this script."))
        if u.path == "/proxy":
            return self.proxy(parse_qs(u.query).get("url", [""])[0])
        self.send(404, b"not found", "text/plain")

    def proxy(self, target):
        p = urlparse(target)
        if p.scheme not in ("http", "https") or not p.hostname:
            return self.send(400, err_page("bad url", "Only http and https addresses can be loaded."))
        if is_private(p.hostname):
            return self.send(403, err_page("blocked", "Local and private network addresses are not proxied."))
        req = Request(target, headers={"User-Agent": UA, "Accept": "*/*",
                                       "Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate"})
        try:
            r = OPENER.open(req, timeout=20)
        except HTTPError as e:
            r = e
        except Exception as e:
            return self.send(502, err_page("connection failed", "%s: %s" % (type(e).__name__, e)))
        try:
            data = r.read(MAX + 1)
            if len(data) > MAX:
                return self.send(413, err_page("too large", "Response is over 20 MB."))
            enc = (r.headers.get("Content-Encoding") or "").lower()
            if enc == "gzip":
                data = gzip.decompress(data)
            elif enc == "deflate":
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    data = zlib.decompress(data, -zlib.MAX_WBITS)
            final = r.geturl() if hasattr(r, "geturl") else target
            ctype = r.headers.get("Content-Type", "application/octet-stream")
            if "text/html" in ctype.lower():
                base = ('<base href="%s">' % final.replace('"', "%22")).encode()
                low = data.lower()
                i = low.find(b"<head")
                if i >= 0:
                    j = data.find(b">", i) + 1
                    data = data[:j] + base + INJECT + data[j:]
                else:
                    data = base + INJECT + data
            extra = [(k, v) for k, v in r.headers.items() if k.lower() not in DROP and k.lower() != "content-type"]
            self.send(r.status if hasattr(r, "status") else 200, data, ctype, extra)
        except Exception as e:
            self.send(502, err_page("read failed", "%s: %s" % (type(e).__name__, e)))


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    url = "http://127.0.0.1:%d" % PORT
    print("[ok] GHOSTNET online at " + url + "   (ctrl+c to stop)")
    threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[ok] shutdown")
