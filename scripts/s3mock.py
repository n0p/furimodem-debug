#!/usr/bin/env python3
"""s3mock.py — S3 mínimo de pruebas (sólo stdlib) que VERIFICA la firma SigV4.

No hay endpoint en las credenciales del usuario, así que para probar de verdad
el camino S3 (firma, PUT, HEAD, ListObjectsV2, multipart) sin depender de un
servicio externo, este servidor implementa lo justo del API S3 y **recalcula la
firma desde la petición HTTP recibida**: si la del cliente no cuadra, contesta
`SignatureDoesNotMatch` igual que S3.

Uso (en el portátil o en el teléfono):
    python3 scripts/s3mock.py --port 9000 --bucket mtk-modem-logs \\
        --access-key KEY --secret-key SECRET --root /tmp/s3mock &
    AWS_... s3put.py --endpoint http://127.0.0.1:9000 --file x --config cfg

Sólo pruebas: sin TLS, sin permisos, sin persistencia (guarda los objetos en
`--root`). No usar en producción.
"""

import argparse
import hashlib
import hmac
import http.server
import os
import sys
import urllib.parse
import xml.etree.ElementTree as ET

STATE = {"objs": {}, "uploads": {}, "bucket": "", "ak": "", "sk": ""}


def hmac_sha256(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def signing_key(secret, date, region):
    k = hmac_sha256(("AWS4" + secret).encode(), date)
    k = hmac_sha256(k, region)
    k = hmac_sha256(k, "s3")
    return hmac_sha256(k, "aws4_request")


def parse_auth(h):
    """Credential=AK/date/region/s3/aws4_request, SignedHeaders=a;b, Signature=x"""
    d = {}
    for part in h.replace("AWS4-HMAC-SHA256 ", "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            d[k.strip()] = v.strip()
    cred = d.get("Credential", "").split("/")
    d["access_key"] = cred[0] if cred else ""
    d["date"] = cred[1] if len(cred) > 1 else ""
    d["region"] = cred[2] if len(cred) > 2 else ""
    d["signed"] = [s for s in d.get("SignedHeaders", "").split(";") if s]
    return d


def canon_query(raw):
    if not raw:
        return ""
    items = []
    for kv in raw.split("&"):
        if not kv:
            continue
        k, _, v = kv.partition("=")
        items.append((urllib.parse.unquote(k), urllib.parse.unquote(v)))
    items.sort()
    q = lambda s: urllib.parse.quote(s, safe="-_.~")
    return "&".join("%s=%s" % (q(k), q(v)) for k, v in items)


def check_sig(h, body):
    a = parse_auth(h.headers.get("Authorization", ""))
    if a["access_key"] != STATE["ak"]:
        return "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."
    path = h.path.split("?")[0]
    chan = ";".join(a["signed"])
    lines = []
    for name in a["signed"]:
        v = h.headers.get(name)
        if v is None:
            return "SignatureDoesNotMatch", "falta la cabecera firmada %s" % name
        lines.append("%s:%s\n" % (name, " ".join(str(v).split())))
    payload = hashlib.sha256(body).hexdigest()
    creq = "\n".join(["%s" % h.command, path, canon_query(h.path.split("?")[1] if "?" in h.path else ""),
                      "".join(lines), chan, payload])
    scope = "%s/%s/s3/aws4_request" % (a["date"], a["region"])
    sts = "\n".join(["AWS4-HMAC-SHA256", h.headers.get("x-amz-date", ""), scope,
                     hashlib.sha256(creq.encode()).hexdigest()])
    sig = hmac.new(signing_key(STATE["sk"], a["date"], a["region"]),
                   sts.encode(), hashlib.sha256).hexdigest()
    if sig != a.get("Signature", ""):
        return ("SignatureDoesNotMatch",
                "calculada %s != recibida %s (canon=%r)" % (sig, a.get("Signature"), creq))
    # el hash del cuerpo tiene que ser el real: así se comprueba que el cliente
    # firma lo que envía de verdad
    if h.headers.get("x-amz-content-sha256") != payload:
        return ("XAmzContentSHA256Mismatch", "sha256 del cuerpo no coincide")
    return None


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        sys.stderr.write("mock %s\n" % (fmt % a))

    def _send(self, code, body=b"", ctype="application/xml", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _err(self, code, xmlcode, msg):
        x = ('<?xml version="1.0"?><Error><Code>%s</Code><Message>%s</Message>'
             '<RequestId>mock</RequestId></Error>' % (xmlcode, msg))
        self._send(code, x.encode())

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _key(self):
        """clave del objeto: acepta path-style (/bucket/k) y virtual-host."""
        u = urllib.parse.urlsplit(self.path)
        p = urllib.parse.unquote(u.path)
        parts = [x for x in p.split("/") if x]
        if parts and parts[0] == STATE["bucket"]:
            parts = parts[1:]
        return "/".join(parts)

    def handle_one(self):
        body = self._body() if self.command in ("PUT", "POST") else b""
        bad = check_sig(self, body)
        if bad:
            return self._err(403, bad[0], bad[1])
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        key = self._key()
        if "uploads" in q and self.command == "POST":
            up = "up%d" % (len(STATE["uploads"]) + 1)
            STATE["uploads"][(key, up)] = []
            x = ('<?xml version="1.0"?><InitiateMultipartUploadResult>'
                 '<Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId>'
                 '</InitiateMultipartUploadResult>' % (STATE["bucket"], key, up))
            return self._send(200, x.encode())
        if "uploadId" in q and self.command == "PUT":
            up = q["uploadId"][0]
            STATE["uploads"].setdefault((key, up), []).append(body)
            return self._send(200, b"", extra={"ETag": '"p%s"' % hashlib.md5(body).hexdigest()})
        if "uploadId" in q and self.command == "POST":
            up = q["uploadId"][0]
            data = b"".join(STATE["uploads"].pop((key, up), []))
            STATE["objs"][key] = data
            self._write(key, data)
            x = ('<?xml version="1.0"?><CompleteMultipartUploadResult><Key>%s</Key>'
                 '<ETag>"%s"</ETag></CompleteMultipartUploadResult>'
                 % (key, hashlib.md5(data).hexdigest()))
            return self._send(200, x.encode())
        if self.command == "PUT":
            STATE["objs"][key] = body
            self._write(key, body)
            return self._send(200, b"", extra={"ETag": '"%s"' % hashlib.md5(body).hexdigest()})
        if self.command == "HEAD":
            if key not in STATE["objs"]:
                return self._send(404, b"")
            d = STATE["objs"][key]
            # como S3: Content-Length con el tamaño real (la app lo verifica)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(d)))
            self.send_header("ETag", '"%s"' % hashlib.md5(d).hexdigest())
            self.end_headers()
            return None
        if self.command == "DELETE":
            if "uploadId" in q:
                STATE["uploads"].pop((key, q["uploadId"][0]), None)
                return self._send(204)
            STATE["objs"].pop(key, None)
            return self._send(204)
        if self.command == "GET" and q.get("list-type") == ["2"]:
            pref = q.get("prefix", [""])[0]
            mx = int(q.get("max-keys", ["1000"])[0])
            items = []
            for k in sorted(STATE["objs"]):
                if k.startswith(pref):
                    items.append(k)
            items = items[:mx]
            cont = "".join("<Contents><Key>%s</Key><Size>%d</Size>"
                           "<LastModified>2026-10-26T00:00:00.000Z</LastModified></Contents>"
                           % (k, len(STATE["objs"][k])) for k in items)
            x = ('<?xml version="1.0"?><ListBucketResult><Name>%s</Name>'
                 '<Prefix>%s</Prefix><KeyCount>%d</KeyCount>%s</ListBucketResult>'
                 % (STATE["bucket"], pref, len(items), cont))
            return self._send(200, x.encode())
        return self._err(400, "Unsupported", "método %s no soportado" % self.command)

    def _write(self, key, data):
        root = STATE["root"]
        p = os.path.join(root, key.replace("/", "_"))
        with open(p, "wb") as f:
            f.write(data)

    def do_GET(self):
        self.handle_one()

    def do_PUT(self):
        self.handle_one()

    def do_POST(self):
        self.handle_one()

    def do_HEAD(self):
        self.handle_one()

    def do_DELETE(self):
        self.handle_one()


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--access-key", required=True)
    ap.add_argument("--secret-key", required=True)
    ap.add_argument("--root", default="/tmp/s3mock")
    a = ap.parse_args(argv)
    os.makedirs(a.root, exist_ok=True)
    STATE.update(bucket=a.bucket, ak=a.access_key, sk=a.secret_key, root=a.root)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print("mock escuchando en http://127.0.0.1:%d (bucket %s)" % (a.port, a.bucket), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1:])
