import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from starlette.websockets import WebSocketDisconnect

import model.infer as infer


@pytest.fixture
def capture(tmp_path):
    """One two-packet flow and one lone SYN."""
    a = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80) / b"hello"
    b = Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1000) / b"world"
    lone = Ether() / IP(src="10.0.0.3", dst="10.0.0.2") / TCP(sport=1, dport=80, flags="S")
    for i, pkt in enumerate((a, b, lone)):
        pkt.time = 1000 + i
    path = tmp_path / "test.pcap"
    wrpcap(str(path), [a, b, lone])
    return path


def upload(client, headers, content, name="test.pcap"):
    return client.post("/upload/pcap", files={"file": (name, content)}, headers=headers)


def ws_login(ws, headers):
    ws.send_json({"type": "auth", "token": headers["Authorization"].split()[1]})
    return ws.receive_json()


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_analyze_saves_an_event_and_explains_it(client, analyst, flow):
    r = client.post("/analyze", json=flow, headers=analyst)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["label"] == "DoS"
    assert body["shap_explanation"][0]["feature"] == "pkt_fwd"
    assert body["shap_explanation"][0]["direction"] == "supports"

    event = client.get("/events", headers=analyst).json()[0]
    assert event["id"] == body["event_id"]
    assert event["created_at"].endswith("Z")   # browsers need the timezone
    assert client.get("/alerts/count", headers=analyst).json()["total"] == 1


@pytest.mark.parametrize("change", [
    {"src_ip": "invalid"}, {"dst_port": 99999}, {"pkt_fwd": -1}, {"flow_duration": "inf"}, {"proto": "ICMP"},
])
def test_invalid_flow_is_rejected(client, analyst, flow, change):
    assert client.post("/analyze", json={**flow, **change}, headers=analyst).status_code == 422


def test_missing_feature_is_rejected(client, analyst, flow):
    del flow["pkt_len_std"]
    assert client.post("/analyze", json=flow, headers=analyst).status_code == 422


def test_no_model_gives_503_instead_of_made_up_predictions(client, analyst, flow, monkeypatch):
    monkeypatch.setattr(infer, "_MODEL", None)
    monkeypatch.setattr(infer, "load_model", lambda: False)
    assert client.post("/analyze", json=flow, headers=analyst).status_code == 503


def test_model_info(client, analyst):
    r = client.get("/model/info", headers=analyst)
    assert r.status_code == 200
    assert r.json()["top10_features"][0] == {"feature": "pkt_fwd", "importance": 1.0}


def test_dismiss_alert(client, analyst, flow):
    client.post("/analyze", json=flow, headers=analyst)
    alert = client.get("/alerts", headers=analyst).json()[0]
    assert client.delete(f"/alerts/{alert['id']}", headers=analyst).status_code == 200
    assert client.get("/alerts", headers=analyst).json() == []


def test_upload_reports_unclassified_flows(client, analyst, capture):
    r = upload(client, analyst, capture.read_bytes())
    assert r.status_code == 200, r.text
    assert r.json()["total_flows"] == 1
    assert r.json()["not_classified"] == {"single_packet": 1}
    assert len(client.get("/events", headers=analyst).json()) == 1


def test_upload_rejects_bad_files(client, analyst):
    assert upload(client, analyst, b"not a capture").status_code == 422
    assert upload(client, analyst, b"").status_code == 422
    assert upload(client, analyst, b"x", "malware.exe").status_code == 400
    assert upload(client, {}, b"x").status_code == 401


def test_oversized_body_is_refused_before_parsing(client, analyst):
    r = client.post("/upload/pcap", content=b"x", headers={**analyst, "Content-Length": str(60 * 1024 * 1024)})
    assert r.status_code == 413


@pytest.mark.parametrize("message", [
    '{"type": "auth", "token": "bad"}', '{"type": "auth"}', "not json", "[]", '{"type": "auth", "token": null}',
])
def test_websocket_rejects_unauthenticated_clients(client, message):
    with client.websocket_connect("/ws") as ws:
        ws.send_text(message)
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 1008


def test_websocket_pushes_new_events_and_alerts(client, analyst, flow):
    with client.websocket_connect("/ws") as ws:
        assert ws_login(ws, analyst)["type"] == "connected"
        client.post("/analyze", json=flow, headers=analyst)
        event, alert = ws.receive_json(), ws.receive_json()
    assert (event["type"], event["data"]["label"]) == ("new_event", "DoS")
    assert (alert["type"], alert["data"]["total"]) == ("new_alert", 1)
