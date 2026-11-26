#!/usr/bin/env python3
"""s3put.py — sube un fichero a S3 con SigV4 hecho a mano (sólo stdlib).

El teléfono no tiene curl, aws-cli ni s3cmd, y la app (fmd-gui) necesita subir
logs de hasta varios GB a un bucket S3 sin instalar nada. Este ayudante usa
http.client/ssl/hashlib/hmac de la biblioteca estándar y firma las peticiones
con AWS Signature Version 4.

Uso:
    s3put.py --file RUTA [--prefix carpeta] [--config ~/.mtk-debug-log-pass]
    s3put.py --file RUTA --check          # valida credenciales/bucket (listado)
    s3put.py --head  CLAVE                # HEAD de un objeto ya subido
    s3put.py --list  [--prefix carpeta]   # lista objetos (verificación)

La configuración sale del fichero INI de la app (`[s3]`: endpoint, region,
bucket, access_key, secret_key, prefix, path_style, multipart_mb) y se puede
pisar con opciones de línea de órdenes o variables de entorno
(AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, AWS_ENDPOINT_URL_S3).

Salida (stdout, una clave=valor por línea) para que la app la lea sin JSON:
    ok true
    key furimodem/2026/10/MDLog1_x.muxz
    bytes 1234
    etag "..."
    url https://bucket.s3.amazonaws.com/furimodem/...
    mode single|multipart
    verify head-ok
Los errores van a stderr con `error ...` y salida 1. El progreso se escribe en
stderr como `progress NN` (la app lo pinta en la barra).

Notas de implementación:
- `path_style = auto` usa path-style si hay endpoint propio (minio, ceph,
  backblaze) y virtual-host si es AWS; `true`/`false` lo fuerzan.
- Firma con UNSIGNED-PAYLOAD no: se calcula SHA-256 del fichero (dos pasadas,
  streaming, sin cargarlo en memoria).
- Ficheros mayores que `multipart_mb` van en multipart (8 MiB por parte);
  se aborta el multipart si algo falla.
- Si el endpoint contesta AuthorizationHeaderMalformed con otra región, se
  reintenta una vez con la región del error (típico al dejar endpoint vacío).
"""

import argparse
import configparser
import datetime
import hashlib
import hmac
import http.client
import mimetypes
import os
import ssl
import sys
import urllib.parse
import xml.etree.ElementTree as ET

CHUNK = 1024 * 1024
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
DEFAULT_ENDPOINT_PREFIX = "s3"


# ---------------------------------------------------------------- utilidades

def die(msg, code=1):
    sys.stderr.write("error %s\n" % msg)
    sys.stderr.flush()
    sys.exit(code)


def progress(pct):
    """Escribe el progreso en stderr (lo lee fmd-gui para la barra)."""
    sys.stderr.write("progress %d\n" % int(max(0, min(100, pct))))
    sys.stderr.flush()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def uri_encode(s, keep_slash=True):
    safe = "-_.~" + ("/" if keep_slash else "")
    return urllib.parse.quote(s, safe=safe)


# ---------------------------------------------------------------- config

def load_config(path):
    """Lee el INI de la app; devuelve dict con las claves de [s3]."""
    cfg = {}
    p = os.path.expanduser(path or "~/.mtk-debug-log-pass")
    if os.path.exists(p):
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        try:
            cp.read(p, encoding="utf-8")
        except Exception as e:  # config rota: mejor decirlo claro
            die("no se puede leer %s: %s" % (p, e))
        if cp.has_section("s3"):
            cfg = {k.strip().lower(): (v or "").strip() for k, v in cp.items("s3")}
    return cfg


def settings(args):
    cfg = load_config(args.config)

    def pick(cli, cfgkey, env=None, default=""):
        if cli:
            return cli
        if env and os.environ.get(env):
            return os.environ[env]
        v = cfg.get(cfgkey, "")
        if isinstance(v, str):
            v = v.strip().strip('"')
        return v or default

    s = {
        "endpoint": pick(args.endpoint, "endpoint", "AWS_ENDPOINT_URL_S3").rstrip("/"),
        "region": pick(args.region, "region", "AWS_REGION", "us-east-1"),
        "bucket": pick(args.bucket, "bucket", None, "mtk-modem-logs"),
        "access_key": pick(args.access_key, "access_key", "AWS_ACCESS_KEY_ID"),
        "secret_key": pick(args.secret_key, "secret_key", "AWS_SECRET_ACCESS_KEY"),
        "prefix": pick(args.prefix, "prefix", None, ""),
        "path_style": (cfg.get("path_style") or "auto").lower(),
        "multipart_mb": int(cfg.get("multipart_mb") or 32),
        "config_path": os.path.expanduser(args.config or "~/.mtk-debug-log-pass"),
    }
    if s["multipart_mb"] < 5:
        s["multipart_mb"] = 5
    missing = [k for k in ("access_key", "secret_key", "bucket") if not s[k]]
    if missing:
        die("falta %s en [s3] de %s" % (", ".join(missing), s["config_path"]))
    if not s["endpoint"]:
        # sin endpoint explícito: AWS por defecto
        s["endpoint"] = "https://%s.%s.amazonaws.com" % (DEFAULT_ENDPOINT_PREFIX, s["region"])
        s["_implicit"] = True
    return s


def path_style(s):
    """auto (por defecto): AWS por virtual-host, cualquier otro endpoint por
    path-style. true/false lo fuerzan."""
    ps = s["path_style"]
    if ps in ("true", "1", "yes", "path"):
        return True
    if ps in ("false", "0", "no", "virtual", "vhost"):
        return False
    return not s.get("_implicit", False)


def split_endpoint(endpoint):
    u = urllib.parse.urlsplit(endpoint if "//" in endpoint else "https://" + endpoint)
    scheme = u.scheme or "https"
    host = u.netloc or u.path
    base = u.path.rstrip("/")
    return scheme, host, base


def host_for(s, key, style):
    """(host, ruta canónica del recurso) para un objeto `key`."""
    scheme, host, base = split_endpoint(s["endpoint"])
    bucket = s["bucket"]
    if style:
        path = "%s/%s/%s" % (base, bucket, uri_encode(key))
        return host, path
    return "%s.%s" % (bucket, host), "%s/%s" % (base, uri_encode(key))


# ---------------------------------------------------------------- SigV4

def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret, datestamp, region, service="s3"):
    k = sign(("AWS4" + secret).encode("utf-8"), datestamp)
    k = sign(k, region)
    k = sign(k, service)
    return sign(k, "aws4_request")


def canonical_query(params):
    if not params:
        return ""
    items = []
    for k, v in params.items():
        items.append((uri_encode(k, False), uri_encode(str(v), False)))
    items.sort()
    return "&".join("%s=%s" % kv for kv in items)


def sigv4_headers(s, method, host, canon_path, params, payload_hash, extra=None, when=None):
    """Cabeceras de la petición firmada (incluida Authorization).

    `when` (datetime UTC) permite fijar la fecha: se usa en las pruebas contra
    el vector publicado por AWS."""
    now = when or datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra:
        for k, v in extra.items():
            headers[k.lower()] = v
    signed = sorted(headers)
    canon_headers = "".join("%s:%s\n" % (h, str(headers[h]).strip()) for h in signed)
    signed_headers = ";".join(signed)
    creq = "\n".join([method, canon_path or "/", canonical_query(params),
                      canon_headers, signed_headers, payload_hash])
    scope = "%s/%s/s3/aws4_request" % (datestamp, s["region"])
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                     sha256_bytes(creq.encode("utf-8"))])
    sig = hmac.new(signing_key(s["secret_key"], datestamp, s["region"]),
                   sts.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = ("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
            % (s["access_key"], scope, signed_headers, sig))
    out = dict(headers)
    out["Authorization"] = auth
    return out


def connect(s):
    scheme, host, _ = split_endpoint(s["endpoint"])
    if scheme == "http":
        return http.client.HTTPConnection(host, timeout=120)
    ctx = ssl.create_default_context()
    return http.client.HTTPSConnection(host, timeout=120, context=ctx)


def request(s, method, key=None, params=None, body=b"", payload_hash=None,
            headers_extra=None, stream=None, stream_len=0):
    """Petición firmada. `stream` = fichero a enviar (body_length stream_len)."""
    style = path_style(s)
    if key is None:
        _, host, base = split_endpoint(s["endpoint"])
        if not style:
            host = "%s.%s" % (s["bucket"], host)
            canon = base or "/"
        else:
            canon = "%s/%s" % (base, s["bucket"])
    else:
        host, canon = host_for(s, key, style)
    if payload_hash is None:
        payload_hash = sha256_bytes(body)
    hdrs = sigv4_headers(s, method, host, canon, params or {}, payload_hash, headers_extra)
    # content-length va DESPUÉS de firmar (S3 no lo incluye en SignedHeaders)
    length = stream_len if stream is not None else len(body)
    hdrs["content-length"] = str(length)
    url = (canon or "/") + ("?" + canonical_query(params) if params else "")
    conn = connect(s)
    try:
        conn.putrequest(method, url, skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        if stream is not None:
            sent = 0
            while True:
                b = stream.read(CHUNK)
                if not b:
                    break
                conn.send(b)
                sent += len(b)
                if length:
                    progress(sent * 100.0 / length)
        elif body:
            conn.send(body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), data
    finally:
        conn.close()


def error_text(data, headers):
    """Mensaje corto de un error S3 (XML Code/Message/Region)."""
    try:
        root = ET.fromstring(data.decode("utf-8", "replace"))
        body = dict((el.tag.split("}")[-1], (el.text or "").strip()) for el in root.iter())
        parts = [body.get("Code", ""), body.get("Message", "")]
        if body.get("Region"):
            parts.append("Region=" + body["Region"])
        if body.get("Endpoint"):
            parts.append("Endpoint=" + body["Endpoint"])
        txt = ": ".join([p for p in parts if p])
        if txt:
            return txt, body
    except Exception:
        pass
    return (data[:300].decode("utf-8", "replace").strip()
            or headers.get("x-amz-request-id", "")), {}


def with_region_retry(s, fn):
    """Ejecuta fn(); si el endpoint dice otra región, reintenta con ella."""
    try:
        return fn()
    except S3Error as e:
        region = (e.body or {}).get("Region")
        if region and region != s["region"]:
            sys.stderr.write("nota: la región correcta es %s, reintentando\n" % region)
            s["region"] = region
            if s.get("_implicit"):
                s["endpoint"] = "https://%s.%s.amazonaws.com" % (DEFAULT_ENDPOINT_PREFIX, region)
            return fn()
        raise


class S3Error(Exception):
    def __init__(self, msg, status=0, body=None):
        Exception.__init__(self, msg)
        self.status = status
        self.body = body or {}


# ---------------------------------------------------------------- operaciones

def object_key(s, path, prefix_override=None):
    prefix = (prefix_override if prefix_override is not None else s["prefix"]).strip("/")
    name = os.path.basename(path)
    parts = [p for p in (prefix, name) if p]
    return "/".join(parts)


def put_single(s, path, key, ctype, size):
    payload = sha256_file(path)
    with open(path, "rb") as f:
        st, hdrs, data = request(s, "PUT", key, payload_hash=payload,
                                 headers_extra={"content-type": ctype},
                                 stream=f, stream_len=size)
    if st not in (200, 201):
        msg, body = error_text(data, hdrs)
        raise S3Error("PUT %s: HTTP %d %s" % (key, st, msg), st, body)
    return hdrs.get("etag", "")


def put_multipart(s, path, key, ctype, size, part_size):
    st, hdrs, data = request(s, "POST", key, params={"uploads": ""},
                             headers_extra={"content-type": ctype})
    if st != 200:
        msg, body = error_text(data, hdrs)
        raise S3Error("CreateMultipartUpload: HTTP %d %s" % (st, msg), st, body)
    upload_id = ET.fromstring(data.decode("utf-8", "replace")).findtext(
        "{http://s3.amazonaws.com/doc/2006-03-01/}UploadId")
    if not upload_id:
        upload_id = ET.fromstring(data.decode("utf-8", "replace")).findtext("UploadId")
    if not upload_id:
        raise S3Error("CreateMultipartUpload sin UploadId: %s" % data[:200], st)
    parts = []
    try:
        with open(path, "rb") as f:
            n = 1
            sent = 0
            while True:
                chunk = f.read(part_size)
                if not chunk:
                    break
                ph = sha256_bytes(chunk)
                pst, phdrs, pdata = request(
                    s, "PUT", key, params={"partNumber": n, "uploadId": upload_id},
                    body=chunk, payload_hash=ph)
                if pst != 200:
                    msg, body = error_text(pdata, phdrs)
                    raise S3Error("UploadPart %d: HTTP %d %s" % (n, pst, msg), pst, body)
                parts.append((n, phdrs.get("etag", "").strip('"')))
                sent += len(chunk)
                progress(sent * 100.0 / max(size, 1))
                n += 1
        xml = "<CompleteMultipartUpload>"
        for num, etag in parts:
            xml += "<Part><PartNumber>%d</PartNumber><ETag>\"%s\"</ETag></Part>" % (num, etag)
        xml += "</CompleteMultipartUpload>"
        body = xml.encode("utf-8")
        cst, chdrs, cdata = request(s, "POST", key, params={"uploadId": upload_id},
                                    body=body, headers_extra={"content-type": "application/xml"})
        if cst != 200:
            msg, b = error_text(cdata, chdrs)
            raise S3Error("CompleteMultipartUpload: HTTP %d %s" % (cst, msg), cst, b)
        return chdrs.get("etag", ""), len(parts)
    except Exception:
        # no dejar partes colgando (consume cuota)
        try:
            request(s, "DELETE", key, params={"uploadId": upload_id})
        except Exception:
            pass
        raise


def head(s, key):
    st, hdrs, data = request(s, "HEAD", key)
    if st != 200:
        msg, body = error_text(data, hdrs)
        raise S3Error("HEAD %s: HTTP %d %s" % (key, st, msg), st, body)
    return hdrs


def list_objects(s, prefix="", max_keys=5):
    params = {"list-type": "2", "max-keys": str(max_keys)}
    if prefix:
        params["prefix"] = prefix
    st, hdrs, data = request(s, "GET", None, params=params)
    if st != 200:
        msg, body = error_text(data, hdrs)
        raise S3Error("ListObjectsV2: HTTP %d %s" % (st, msg), st, body)
    root = ET.fromstring(data.decode("utf-8", "replace"))
    out = []
    for el in root.iter():
        if el.tag.split("}")[-1] == "Contents":
            d = {}
            for c in el:
                d[c.tag.split("}")[-1]] = (c.text or "").strip()
            out.append(d)
    return out


def public_url(s, key):
    scheme, host, base = split_endpoint(s["endpoint"])
    if path_style(s):
        return "%s://%s%s/%s/%s" % (scheme, host, base, s["bucket"], uri_encode(key))
    return "%s://%s.%s%s/%s" % (scheme, s["bucket"], host, base, uri_encode(key))


def do_check(s):
    objs = with_region_retry(s, lambda: list_objects(s, s["prefix"], 1))
    print("ok true")
    print("region %s" % s["region"])
    print("endpoint %s" % s["endpoint"])
    print("path_style %s" % ("true" if path_style(s) else "false"))
    print("bucket %s" % s["bucket"])
    print("objects_in_prefix %d" % len(objs))
    return 0


def do_upload(s, args):
    path = os.path.expanduser(args.file)
    if not os.path.isfile(path):
        die("no existe %s" % path)
    size = os.path.getsize(path)
    key = args.key or object_key(s, path, args.prefix if args.prefix is not None else None)
    ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
    part_size = max(8, s["multipart_mb"]) * 1024 * 1024
    progress(0)
    if size > part_size:
        etag, nparts = with_region_retry(s, lambda: put_multipart(s, path, key, ctype, size, part_size))
        mode = "multipart(%d)" % nparts
    else:
        etag = with_region_retry(s, lambda: put_single(s, path, key, ctype, size))
        mode = "single"
    progress(100)
    verify = "sin-verificar"
    if not args.no_verify:
        hdrs = with_region_retry(s, lambda: head(s, key))
        got = int(hdrs.get("content-length") or -1)
        if got != size:
            raise S3Error("HEAD dice %s B y el fichero %d B" % (got, size))
        verify = "head-ok"
    print("ok true")
    print("key %s" % key)
    print("bucket %s" % s["bucket"])
    print("bytes %d" % size)
    print("etag %s" % (etag or "").strip('"'))
    print("mode %s" % mode)
    print("verify %s" % verify)
    print("region %s" % s["region"])
    print("url %s" % public_url(s, key))
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description="Sube ficheros a S3 con SigV4 (stdlib).")
    ap.add_argument("--config", default="~/.mtk-debug-log-pass")
    ap.add_argument("--file")
    ap.add_argument("--key", help="clave destino completa (por defecto prefijo/nombre)")
    ap.add_argument("--prefix", default=None, help="prefijo (pisa el del config)")
    ap.add_argument("--bucket")
    ap.add_argument("--region")
    ap.add_argument("--endpoint")
    ap.add_argument("--access-key", dest="access_key")
    ap.add_argument("--secret-key", dest="secret_key")
    ap.add_argument("--check", action="store_true", help="valida credenciales listando")
    ap.add_argument("--head", metavar="CLAVE", help="HEAD de un objeto")
    ap.add_argument("--list", action="store_true", help="lista objetos del prefijo")
    ap.add_argument("--no-verify", action="store_true", help="no hacer HEAD tras subir")
    a = ap.parse_args(argv)
    s = settings(a)
    try:
        if a.check:
            return do_check(s)
        if a.head:
            h = with_region_retry(s, lambda: head(s, a.head))
            print("ok true")
            print("key %s" % a.head)
            print("bytes %s" % h.get("content-length", ""))
            print("etag %s" % (h.get("etag", "") or "").strip('"'))
            print("last_modified %s" % h.get("last-modified", ""))
            return 0
        if a.list:
            objs = with_region_retry(s, lambda: list_objects(s, a.prefix or s["prefix"], 50))
            for o in objs:
                print("object %s\t%s\t%s" % (o.get("Key", ""), o.get("Size", ""),
                                             o.get("LastModified", "")))
            print("ok true")
            print("count %d" % len(objs))
            return 0
        if not a.file:
            ap.error("falta --file (o --check/--head/--list)")
        return do_upload(s, a)
    except S3Error as e:
        die(str(e))
    except (OSError, ssl.SSLError) as e:
        die("conexión con %s: %s" % (s["endpoint"], e))
    except KeyboardInterrupt:
        die("interrumpido", 130)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
