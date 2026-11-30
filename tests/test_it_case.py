"""Caso DEMO-1: vigilancia del colector y reconstrucción del caso (H03; diseño §10 «Eventos», «Grafo»)."""
import http.client
import json
import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path

from it_support import fresh_db
from test_it_view import ID, T0, Clock

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import admin
    import case
    import oidc
    import store
    from test_it_admin import AUD, ISS, Idp
import agent as agent_mod  # noqa: E402

CUT = T0 + timedelta(seconds=62)   # 10:01:02Z
AUTH = {"method": "basic", "outcome": "failed", "status": 401}


def demo1(test):
    """DEMO-1 (diseño §10 «Eventos»): siete originales de T1/S1 con sus horas de observación y recepción.
    Devuelve {"E1": event_id, …}."""
    sc = Clock(T0)
    q = str(Path(tempfile.mkdtemp()) / "q.db")
    b1 = agent_mod.Agent(q, tenant_id="T1", sensor_id="S1", now=sc)
    b1.health = lambda: {"http": {"state": "running", "restarts": 0}}
    E = {}

    def at(sensor_s, collector_s=None):
        sc.t = T0 + timedelta(seconds=sensor_s)
        if collector_s is not None:
            test.cc.t = T0 + timedelta(seconds=collector_s)

    def push(a):
        a.settle(test.st.ingest(ID, a.batch()))

    at(1)
    E["E1"] = b1.emit("network.connection.start", {"src": "192.0.2.8:50101", "dst": "192.0.2.20:8080",
                                                   "interface": "decoy0", "transport": "tcp"}, "A")
    at(2, 2)
    push(b1)
    E["E2"] = b1.emit("auth.result", AUTH, "A", E["E1"])
    at(5, 3)
    push(b1)
    E["E3"] = b1.emit("network.connection.start", {"src": "192.0.2.8:50102", "dst": "192.0.2.20:8080",
                                                   "interface": "decoy0", "transport": "tcp"}, "B")
    E["E4"] = b1.heartbeat()
    at(5, 6)
    push(b1)
    at(36, 36)
    (E["E5"],) = test.st.watch()
    skew = {"state": "synced", "offset_ms": 300_000, "uncertainty_ms": 2_000, "source": "ntp"}
    b2 = agent_mod.Agent(q, tenant_id="T1", sensor_id="S1", now=sc, clock_info=lambda: dict(skew))
    at(360, 61)
    E["E6"] = b2.emit("sensor.lifecycle", {"event": "start"}, None)
    push(b2)
    with test.st.connect() as c:
        (E["E7"],) = [r[0] for r in c.execute("""SELECT event_id FROM originals WHERE sensor_id='C1'
                                                 AND sequence=2""")]
    test.b2, test.sc = b2, sc
    return E


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class WatchdogTest(unittest.TestCase):
    """E5 y E7: el colector produce sus propios originales con recibo, como productor C1."""

    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.a = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T1", sensor_id="S1",
                                 now=self.cc)

    def at(self, seconds):
        self.cc.t = T0 + timedelta(seconds=seconds)

    def push(self):
        return self.a.settle(self.st.ingest(ID, self.a.batch()))

    def own(self):
        with self.st.connect() as c:
            rows = c.execute("""SELECT envelope, raw, receipt FROM originals WHERE tenant_id='T1' AND sensor_id='C1'
                                ORDER BY sequence""").fetchall()
        return [(env, json.loads(bytes(raw)), receipt) for env, raw, receipt in rows]

    def test_overdue_heartbeat_and_first_reception_after_it_are_collector_originals(self):
        self.at(5)
        e4 = self.a.heartbeat()
        self.at(6)
        self.push()
        self.at(35)
        self.assertEqual(self.st.watch(), [], "a los 29 s aún no vence")
        self.at(36)
        (e5_id,) = self.st.watch()
        self.assertEqual(self.st.watch(), [], "un vencimiento se registra una sola vez")
        self.at(61)
        e6 = self.a.emit("sensor.lifecycle", {"event": "start"}, None)
        self.push()
        (e5, e7) = self.own()
        self.assertEqual(e5[0]["event_id"], e5_id)
        self.assertEqual([(env["sensor_id"], env["sequence"], env["kind"], env["observed_at"])
                          for env, _, _ in (e5, e7)],
                         [("C1", 1, "collector.visibility", "2026-11-25T10:00:36Z"),
                          ("C1", 2, "collector.visibility", "2026-11-25T10:01:01Z")])
        self.assertEqual(e5[0]["boot_id"], e7[0]["boot_id"])
        self.assertEqual(e5[1], {"kind": "collector.visibility", "event": "heartbeat_overdue", "sensor_id": "S1",
                                 "last_event_id": e4, "last_received_at": "2026-11-25T10:00:06Z",
                                 "deadline_s": 30})
        self.assertEqual(e7[1], {"kind": "collector.visibility", "event": "reception_resumed", "sensor_id": "S1",
                                 "event_id": e6, "after_event_id": e5_id})
        self.assertEqual(e7[0]["parent_event_id"], e5_id)
        for _, _, receipt in (e5, e7):
            self.assertTrue(store.verify_receipt(self.st.public_key(), receipt))
        self.at(62)
        self.a.emit("sensor.lifecycle", {"event": "ready"}, None)
        self.push()
        self.assertEqual(len(self.own()), 2, "sólo la primera recepción tras el aviso")

    def test_a_sensor_cannot_speak_as_the_collector(self):
        forged = self.a.emit("collector.visibility", {"event": "heartbeat_overdue", "sensor_id": "S2"}, None)
        (r,) = self.st.ingest(ID, self.a.batch())
        self.assertEqual((r["event_id"], r["result"], r["reason"]), (forged, "rejected", "reserved_kind"))
        self.assertEqual(self.own(), [])


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class CaseTest(unittest.TestCase):
    """Un caso en cuatro vistas: DEMO-1 reconstruido al corte 10:01:02Z (diseño §10)."""

    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.n = {v: k for k, v in self.E.items()}   # event_id → E1…E7, para leer las aserciones
        # Un registro posterior al corte no entra en el caso.
        self.cc.t = CUT + timedelta(seconds=5)
        self.post_cut = self.b2.heartbeat()
        self.b2.settle(self.st.ingest(ID, self.b2.batch()))
        self.case = case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "analista@T1")

    def names(self, ids):
        return [self.n.get(i, i) for i in ids]

    def test_the_snapshot_holds_exactly_the_seven_originals_up_to_the_cut(self):
        snap = case.reconstruct(self.st, "T1", "DEMO-1")
        self.assertEqual(snap["cut"], "2026-11-25T10:01:02Z")
        self.assertEqual(self.names(e["event_id"] for e in snap["events"]), [f"E{i}" for i in range(1, 8)])
        e6 = next(e for e in snap["events"] if e["event_id"] == self.E["E6"])
        self.assertEqual((e6["observed_at"], e6["received_at"]), ("2026-11-25T10:06:00Z", "2026-11-25T10:01:01Z"),
                         "la hora original se conserva")
        self.assertEqual(e6["corrected_at"], {"at": "2026-11-25T10:01:00Z", "uncertainty_s": 2.0,
                                              "basis": "offset declarado por el sensor"})
        self.assertTrue(all("raw" not in e for e in snap["events"]), "el original exige permiso aparte")

    def test_two_connections_from_one_ip_stay_two_sessions_and_b_has_no_close(self):
        snap = case.reconstruct(self.st, "T1", "DEMO-1")
        a, b = snap["sessions"]
        self.assertEqual((a["session_id"], self.names(a["events"]), a["src"], a["state"]),
                         ("A", ["E1", "E2"], "192.0.2.8:50101", "sin cierre observado al corte"))
        self.assertEqual((b["session_id"], self.names(b["events"]), b["src"], b["state"]),
                         ("B", ["E3"], "192.0.2.8:50102", "sin continuación observada al corte"))
        self.assertEqual(a["alerts"], [{"rule": "it.credential_presented", "evidence": [self.E["E1"], self.E["E2"]]}])
        self.assertEqual(b["alerts"], [])

    def test_the_heartbeat_reports_plugin_health_and_its_own_queue(self):
        e4 = next(e for e in case.reconstruct(self.st, "T1", "DEMO-1")["events"] if e["event_id"] == self.E["E4"])
        # E3 aún está en la cola del agente cuando sale el latido: el agente lo declara así.
        self.assertEqual((e4["summary"]["plugins"], e4["summary"]["queued"]),
                         ({"http": {"state": "running", "restarts": 0}}, 1))

    def test_the_gap_shows_doubt_from_the_last_heartbeat_and_the_alert_from_the_deadline(self):
        (gap,) = case.reconstruct(self.st, "T1", "DEMO-1")["huecos"]
        self.assertEqual(gap, {"sensor_id": "S1", "last_received_at": "2026-11-25T10:00:06Z",
                               "overdue_at": "2026-11-25T10:00:36Z", "resumed_at": "2026-11-25T10:01:01Z",
                               "evidence": [self.E[k] for k in ("E4", "E5", "E6", "E7")]})

    def test_the_fleet_view_closes_the_hueco_at_the_same_reanudacion(self):
        import view
        self.b2.heartbeat()
        self.cc.t = CUT + timedelta(seconds=20)
        self.b2.settle(self.st.ingest(ID, self.b2.batch()))
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertEqual([(store.rfc3339(a), store.rfc3339(b)) for a, b in s["colector"]["huecos"]],
                         [("2026-11-25T10:00:06Z", "2026-11-25T10:01:01Z")], "E4 → E6, no hasta el siguiente latido")

    def test_every_edge_carries_semantics_sources_and_rule_revision(self):
        edges = case.reconstruct(self.st, "T1", "DEMO-1")["edges"]
        got = sorted((e["type"], e["source"], e["target"], e["semantics"], e["rule"], tuple(self.names(e["evidence"])))
                     for e in edges)
        self.assertEqual(got, sorted([
            ("CONNECTED_TO", f"connection:{self.E['E1']}", "asset:decoy0/192.0.2.20:8080", "observed", "sensor",
             ("E1",)),
            ("CONNECTED_TO", f"connection:{self.E['E3']}", "asset:decoy0/192.0.2.20:8080", "observed", "sensor",
             ("E3",)),
            ("PART_OF_SESSION", f"action:{self.E['E2']}", "session:A", "observed", "sensor", ("E2",)),
            ("SHARES_SOURCE", "session:A", "session:B", "derived", "ip-eq/1", ("E1", "E3")),
            ("NO_FURTHER_OBSERVATION", "session:B", "cut:2026-11-25T10:01:02Z", "derived", "snapshot/1",
             ("E3", "E4", "E5", "E7")),
            ("VISIBILITY_GAP", "sensor:S1", f"interval:{self.E['E5']}", "derived", "timeout/1",
             ("E4", "E5", "E6", "E7")),
            ("VISIBILITY_GAP", f"interval:{self.E['E5']}", f"resumption:{self.E['E7']}", "derived", "timeout/1",
             ("E4", "E5", "E6", "E7")),
        ]))
        self.assertTrue(all(e["computed_at"] and e["evidence"] for e in edges))

    def test_the_graph_has_keyed_nodes_and_pages_by_node_budget(self):
        full = case.reconstruct(self.st, "T1", "DEMO-1")
        self.assertEqual(full["rules_revision"], case.RULES_REVISION)
        keys = {(n["tenant"], n["type"], n["id"]) for n in full["nodes"]}
        self.assertTrue({("T1", "case", "DEMO-1"), ("T1", "sensor", "S1"), ("T1", "session", "A"),
                         ("T1", "connection", self.E["E1"]), ("T1", "asset", "decoy0/192.0.2.20:8080")} <= keys)
        self.assertIsNone(full["next_cursor"])
        seen, cursor, pages = [], 0, 0
        while cursor is not None:
            page = case.reconstruct(self.st, "T1", "DEMO-1", budget=3, cursor=cursor)
            self.assertLessEqual(len(page["nodes"]), 3)
            self.assertTrue(page["edges"], "cada página avanza")
            seen += page["edges"]
            cursor, pages = page["next_cursor"], pages + 1
        self.assertEqual(seen, full["edges"])
        self.assertGreater(pages, 1)
        self.assertNotIn("edges", case.reconstruct(self.st, "T1", "DEMO-1", graph=False))

    def test_each_id_opens_its_detail_with_the_signed_receipt(self):
        d = case.event(self.st, "T1", "DEMO-1", self.E["E2"])
        self.assertEqual((d["kind"], d["session_id"], d["parent_event_id"]), ("auth.result", "A", self.E["E1"]))
        self.assertTrue(store.verify_receipt(self.st.public_key(), d["receipt"]))
        self.assertEqual(d["original"], {"available": False, "requires": "raw.read"})
        with self.assertRaises(case.CaseError):
            case.event(self.st, "T1", "DEMO-1", self.post_cut)   # recibido tras el corte: fuera del caso

    def test_the_shared_source_hypothesis_is_an_annotation_hidden_by_default(self):
        case.annotate(self.st, "T1", "DEMO-1", "analista@T1", "session:A", "session:B",
                      "Mismo origen observado", "Podría ser un mismo equipo o varios tras NAT",
                      [self.E["E1"], self.E["E3"]])
        self.assertNotIn("INFERRED_RELATED_TO", [e["type"] for e in case.reconstruct(self.st, "T1", "DEMO-1")["edges"]])
        (inf,) = [e for e in case.reconstruct(self.st, "T1", "DEMO-1", inferred=True)["edges"]
                  if e["type"] == "INFERRED_RELATED_TO"]
        self.assertEqual((inf["semantics"], inf["confidence"], inf["alternative"]),
                         ("inferred", "sin calibrar", "Podría ser un mismo equipo o varios tras NAT"))
        snap = case.reconstruct(self.st, "T1", "DEMO-1", inferred=True)
        self.assertEqual(len(snap["sessions"]), 2, "una inferencia nunca fusiona sesiones")

    def test_the_analyst_decides_with_a_justification_citing_case_evidence(self):
        d = case.decide(self.st, "T1", "DEMO-1", "analista@T1", "investigar",
                        "Autenticación denegada en A; B sin continuación; silencio con causa pendiente",
                        [self.E["E2"], self.E["E5"]])
        self.assertEqual((d["decision"], d["actor"]), ("investigar", "analista@T1"))
        self.assertEqual(case.reconstruct(self.st, "T1", "DEMO-1")["artifacts"], {"collected": [],
                                                                                 "state": "ningún artefacto recogido"})
        self.assertEqual(case.reconstruct(self.st, "T1", "DEMO-1")["decisions"][-1]["evidence"],
                         [self.E["E2"], self.E["E5"]])
        for bad in (("cerrar", "x", [self.E["E2"]]), ("investigar", "", [self.E["E2"]]),
                    ("investigar", "x", []), ("investigar", "x", ["fuera-del-caso"])):
            with self.subTest(bad), self.assertRaises(case.CaseError):
                case.decide(self.st, "T1", "DEMO-1", "analista@T1", *bad)

    def test_a_case_never_crosses_tenants(self):
        with self.assertRaises(case.CaseError):
            case.reconstruct(self.st, "T2", "DEMO-1")
        with self.assertRaises(case.CaseError):
            case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "otro")   # ya existe: no se reescribe el corte


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class CaseApiTest(unittest.TestCase):
    """Pantalla de sesión: sessions.read para ver, graph.read para las inferencias, case.write para decidir."""

    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.idp = Idp()
        srv = admin.serve("127.0.0.1", 0, self.st, oidc.Verifier(self.idp.jwks, issuer=ISS, audience=AUD), pin="x")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]

    def call(self, method, path, body=None, **claims):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        token = self.idp.token(**({"roles": ["analyst"]} | claims))
        c.request(method, path, body=json.dumps(body) if body is not None else None,
                  headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")

    def open(self, **claims):
        return self.call("POST", "/api/v1/cases", {"case_id": "DEMO-1", "sensor_id": "S1",
                                                   "cut": "2026-11-25T10:01:02Z"}, **claims)

    def test_the_analyst_opens_reads_and_decides_a_case(self):
        self.assertEqual(self.open(roles=["operator"])[0], 403)
        self.assertEqual(self.open()[0], 201)
        self.assertEqual(self.open()[0], 409, "el corte de un caso no se reescribe")
        status, body = self.call("GET", "/api/v1/cases/DEMO-1")
        self.assertEqual((status, len(body["events"]), [x["session_id"] for x in body["sessions"]]),
                         (200, 7, ["A", "B"]))
        self.assertEqual(self.call("GET", "/api/v1/cases/DEMO-1", tenant="T2")[0], 404)
        self.assertEqual(self.call("POST", "/api/v1/cases/DEMO-1/decisions",
                                   {"decision": "investigar", "justification": "x",
                                    "evidence": ["fuera-del-caso"]})[0], 422)
        status, d = self.call("POST", "/api/v1/cases/DEMO-1/decisions",
                              {"decision": "investigar", "justification": "Autenticación denegada en A",
                               "evidence": [self.E["E1"], self.E["E2"]]})
        self.assertEqual((status, d["actor"]), (201, "ana"))
        status, detail = self.call("GET", f"/api/v1/cases/DEMO-1/events/{self.E['E2']}")
        self.assertEqual((status, detail["event_id"], json.loads(detail["receipt"]["body"])["receipt_id"]),
                         (200, self.E["E2"], detail["receipt_id"]))
        self.assertEqual(self.call("GET", "/api/v1/cases/DEMO-1/events/nada")[0], 404)
        status, page = self.call("GET", "/api/v1/cases/DEMO-1?budget=3&cursor=0")
        self.assertEqual((status, len(page["nodes"]) <= 3, page["next_cursor"] is not None), (200, True, True))
        self.assertEqual(self.call("GET", "/api/v1/cases/DEMO-1?budget=x")[0], 422)
        trail = [(a["operation"], a["outcome"]) for a in self.st.admin_actions("T1")]
        self.assertEqual(trail, [("case.open", "denied"), ("case.open", "allowed"), ("case.open", "denied"),
                                 ("case.decide", "denied"), ("case.decide", "allowed")])

    def test_inferences_need_graph_read_and_writes_need_recent_mfa(self):
        self.open()
        status, body = self.call("POST", "/api/v1/cases/DEMO-1/annotations",
                                 {"source": "session:A", "target": "session:B", "justification": "Misma IP",
                                  "alternative": "Varios equipos tras NAT", "evidence": [self.E["E1"], self.E["E3"]]})
        self.assertEqual(status, 201)
        self.assertEqual(self.call("GET", "/api/v1/cases/DEMO-1?inferred=1", roles=["operator"])[0], 403)
        _, plain = self.call("GET", "/api/v1/cases/DEMO-1")
        _, full = self.call("GET", "/api/v1/cases/DEMO-1?inferred=1")
        self.assertEqual(len(full["edges"]) - len(plain["edges"]), 1)
        stale = int(__import__("time").time()) - 3600
        self.assertEqual(self.call("POST", "/api/v1/cases/DEMO-1/decisions",
                                   {"decision": "investigar", "justification": "x", "evidence": [self.E["E2"]]},
                                   auth_time=stale)[0], 403)


if __name__ == "__main__":
    unittest.main()
