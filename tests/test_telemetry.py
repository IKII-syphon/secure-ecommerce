"""Uji otomatis untuk pembentuk payload dan parser Connection String Application Insights."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import telemetry  # noqa: E402


def test_parse_valid_connection_string():
    cs = "InstrumentationKey=test-ikey-0000;IngestionEndpoint=https://indonesiacentral-0.in.applicationinsights.azure.com/"
    ikey, url = telemetry.parse_connection_string(cs)
    assert ikey == "test-ikey-0000"
    assert url == "https://indonesiacentral-0.in.applicationinsights.azure.com/v2/track"


def test_parse_rejects_non_https_endpoint():
    cs = "InstrumentationKey=1234;IngestionEndpoint=http://insecure.example.com/"
    assert telemetry.parse_connection_string(cs) == (None, None)


def test_build_trace_and_request_payload():
    tp = telemetry.build_trace_payload("ikey-1", "activity action=login_failed ip=1.2.3.4", severity_level=2,
                                       properties={"action": "login_failed"})
    assert tp["data"]["baseType"] == "MessageData"
    assert tp["data"]["baseData"]["severityLevel"] == 2
    rp = telemetry.build_request_payload("ikey-1", "GET /", "https://example.com/", 125.4, 200, True)
    assert rp["data"]["baseType"] == "RequestData"
    assert rp["data"]["baseData"]["responseCode"] == "200"
    assert rp["data"]["baseData"]["success"] is True