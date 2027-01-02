"""One TCP connection inside TLS each. tls.py server LISTEN PORT TO PORT CERT KEY | tls.py client LISTEN PORT TO PORT CA NAME"""
import asyncio, ssl, sys
how, at, port, to, tport, a, b = sys.argv[1:8]
if how == "server": c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(a, b)
else: c = ssl.create_default_context(cafile=a); c.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
async def pipe(r, w):
    try:
        while d := await r.read(65536): w.write(d); await w.drain()
    except (OSError, ssl.SSLError): pass
    finally: w.close()
async def one(r, w):
    try: r2, w2 = await asyncio.wait_for(asyncio.open_connection(to, int(tport), **({} if how == "server" else dict(ssl=c, server_hostname=b))), 15)
    except Exception as e: print("no way on:", e, flush=True); return w.close()
    await asyncio.gather(pipe(r, w2), pipe(r2, w))
async def main():
    async with await asyncio.start_server(one, at, int(port), ssl=c if how == "server" else None) as s: await s.serve_forever()
asyncio.run(main())
