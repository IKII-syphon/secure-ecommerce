"""Pengirim telemetri ringan ke Azure Application Insights (tanpa SDK eksternal)."""
import datetime
import json
import threading
import urllib.error
import urllib.parse
import urllib.request


def parse_connection_string(conn_str):
    parts = {}
    for item in (conn_str or "").split(";"):
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
    ikey = parts.get("InstrumentationKey", "")
    endpoint = parts.get("IngestionEndpoint", "").rstrip("/")
    if not ikey or urllib.parse.urlparse(endpoint).scheme != "https":
        return None, None
    return ikey, endpoint + "/v2/track"


def build_trace_payload(ikey, message, severity_level=1, properties=None):
    return {
        "name": "Microsoft.ApplicationInsights.Message",
        "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "iKey": ikey,
        "data": {
            "baseType": "MessageData",
            "baseData": {
                "ver": 2,
                "message": str(message)[:500],
                "severityLevel": severity_level,
                "properties": properties or {},
            },
        },
    }


def build_request_payload(ikey, name, url, duration_ms, response_code, success):
    total_ms = max(0, int(duration_ms))
    secs, ms = divmod(total_ms, 1000)
    mins, secs = divmod(secs, 60)
    hrs, mins = divmod(mins, 60)
    return {
        "name": "Microsoft.ApplicationInsights.Request",
        "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "iKey": ikey,
        "data": {
            "baseType": "RequestData",
            "baseData": {
                "ver": 2,
                "id": f"req-{int(duration_ms * 1000)}",
                "name": str(name)[:128],
                "duration": f"00.{hrs:02d}:{mins:02d}:{secs:02d}.{ms:03d}0000" if False else f"{hrs:02d}:{mins:02d}:{secs:02d}.{ms:03d}0000",
                "responseCode": str(response_code),
                "success": bool(success),
                "url": str(url)[:512],
            },
        },
    }


def _post_async(track_url, payload):
    if urllib.parse.urlparse(track_url).scheme != "https":
        return
    req = urllib.request.Request(
        track_url,
        data=json.dumps([payload]).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3):  # nosec B310 - skema https sudah divalidasi di atas
            pass
    except Exception:
        pass


def send_trace(conn_str, message, severity_level=1, properties=None):
    ikey, track_url = parse_connection_string(conn_str)
    if not ikey:
        return
    payload = build_trace_payload(ikey, message, severity_level, properties)
    threading.Thread(target=_post_async, args=(track_url, payload), daemon=True).start()


def send_request(conn_str, name, url, duration_ms, response_code, success):
    ikey, track_url = parse_connection_string(conn_str)
    if not ikey:
        return
    payload = build_request_payload(ikey, name, url, duration_ms, response_code, success)
    threading.Thread(target=_post_async, args=(track_url, payload), daemon=True).start()