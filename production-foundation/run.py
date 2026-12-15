import os
from app import Handler, init_db, ThreadingHTTPServer

init_db()
host = os.getenv("MAWA_HOST","127.0.0.1")
port = int(os.getenv("MAWA_PORT","8080"))
print(f"MAWA HQ listening on http://{host}:{port}", flush=True)
ThreadingHTTPServer((host,port),Handler).serve_forever()
