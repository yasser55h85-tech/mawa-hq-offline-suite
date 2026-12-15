import os
import tempfile
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import app


class MAWAAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fd,path=tempfile.mkstemp()
        os.close(fd)
        os.unlink(path)
        app.DB_PATH=path
        app.init_db()
        cls.http=app.ThreadingHTTPServer(("127.0.0.1",0),app.Handler)
        import threading
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True)
        cls.thread.start()
        cls.base=f"http://127.0.0.1:{cls.http.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        os.unlink(app.DB_PATH)

    def request(self,path,method="GET",body=None,cookie=None,csrf=None):
        data=None if body is None else __import__("json").dumps(body).encode()
        headers={"Content-Type":"application/json"}
        if cookie: headers["Cookie"]=cookie
        if csrf: headers["X-CSRF-Token"]=csrf
        req=Request(self.base+path,data=data,headers=headers,method=method)
        try:
            response=urlopen(req)
        except HTTPError as error:
            response=error
        raw=response.read()
        try: payload=__import__("json").loads(raw)
        except: payload={}
        return response.status,dict(response.headers),payload

    def test_owner_setup_login_employee_and_task(self):
        status,_,setup=self.request("/api/setup/status")
        self.assertEqual(status,200); self.assertTrue(setup["needs_owner"])
        status,headers,data=self.request("/api/setup/owner","POST",{
            "name":"مالك الاختبار","email":"owner@example.invalid","password":"Owner-Password-123456"
        })
        self.assertEqual(status,200)
        cookie=headers["Set-Cookie"].split(";")[0]
        csrf=data["csrf"]
        status,_,data=self.request("/api/me",cookie=cookie)
        self.assertEqual(status,200); self.assertEqual(data["user"]["role"],"owner")
        status,_,data=self.request("/api/employees","POST",{
            "name":"موظف الاختبار","email":"employee@example.invalid","department":"الهندسة",
            "title":"مهندس","role":"employee","temporary_password":"Employee-Password-123456","csrf":csrf
        },cookie=cookie,csrf=csrf)
        self.assertEqual(status,201)
        status,_,data=self.request("/api/tasks","POST",{
            "title":"مهمة اختبار","description":"الوصف","priority":"high","assignee_id":2,"csrf":csrf
        },cookie=cookie,csrf=csrf)
        self.assertEqual(status,201)

    def test_health_and_static(self):
        status,_,_=self.request("/api/health"); self.assertEqual(status,200)
        status,_,_=self.request("/"); self.assertEqual(status,200)


if __name__=="__main__":
    unittest.main()
