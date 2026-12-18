import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ipmi_scanner import sensors, snmp, web  # noqa: E402
from ipmi_scanner.config import Config  # noqa: E402
from ipmi_scanner.service import ScanService  # noqa: E402
from ipmi_scanner.storage import Storage  # noqa: E402


class FakeSensorClient:
    def __init__(self, values):
        self.values = values

    def get(self, oid):
        return self.values.get(oid.lstrip("."))


class SensorPollTest(unittest.TestCase):
    def test_erd23_values_and_scaling(self):
        client = FakeSensorClient({
            snmp.OID_SYS_DESCR: b"SNR ERD-2.3-DHT22 v1.4",
            snmp.OID_SYS_NAME: b"SNR ERD-2.3",
            sensors.OID_SNR_ERD_TEMPERATURE: 23,
            sensors.OID_SNR_ERD_HUMIDITY: 45,
            sensors.OID_SNR_ERD_VOLTAGE: 512,
        })
        d = sensors.poll({"ip": "10.0.0.50"}, client=client)
        self.assertEqual((d["temperature"], d["humidity"], d["voltage"]), (23.0, 45.0, 5.12))
        self.assertEqual(d["sys_name"], "SNR ERD-2.3")
        self.assertEqual(d["model"], "SNR ERD-2.3-DHT22 v1.4")

    def test_negative_temp_missing_humidity_and_tenths(self):
        base = {
            snmp.OID_SYS_DESCR: b"SNR ERD-2.3",
            snmp.OID_SYS_NAME: b"SNR ERD-2.3",
            sensors.OID_SNR_ERD_TEMPERATURE: -5,
            sensors.OID_SNR_ERD_HUMIDITY: None,
            sensors.OID_SNR_ERD_VOLTAGE: None,
        }
        d = sensors.poll({"ip": "10.0.0.50"}, client=FakeSensorClient(base))
        self.assertEqual((d["temperature"], d["humidity"], d["voltage"]), (-5.0, None, None))
        base[sensors.OID_SNR_ERD_TEMPERATURE] = 24
        base[sensors.OID_SNR_ERD_HUMIDITY] = 455
        d = sensors.poll({"ip": "10.0.0.50"}, client=FakeSensorClient(base))
        self.assertEqual(d["humidity"], 45.5)

    def test_no_temperature_is_error(self):
        client = FakeSensorClient({snmp.OID_SYS_DESCR: b"switch", sensors.OID_SNR_ERD_TEMPERATURE: None})
        with self.assertRaises(snmp.SnmpError):
            sensors.poll({"ip": "10.0.0.50"}, client=client)


class SnmpV1Test(unittest.TestCase):
    def test_make_client_version_and_sensor_default(self):
        from ipmi_scanner.config import SensorConfig
        self.assertEqual(SensorConfig().snmp_version, "1")
        c1 = snmp.make_client("127.0.0.1", {"snmp_version": "1", "community": "public"})
        c2 = snmp.make_client("127.0.0.1", {"snmp_version": "2c", "community": "public"})
        self.assertEqual((c1.version, c2.version), (0, 1))

    def test_v1_wire_get_no_such_name_and_walk_getnext(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        data = {
            snmp.OID_SYS_DESCR: b"SNR ERD-2S",
            snmp.OID_SYS_NAME: b"SNR ERD-2.3",
            sensors.OID_SNR_ERD_TEMPERATURE: 24,
            sensors.OID_SNR_ERD_VOLTAGE: 505,
            # humidity отсутствует: SNMPv1 вернёт noSuchName
        }
        seen_versions = []
        seen_pdus = []
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    pkt, addr = srv.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                _t, seq, _ = snmp._read_tlv(pkt, 0)
                _t, ver_raw, p = snmp._read_tlv(seq, 0)
                req_ver = snmp._decode_int(ver_raw)
                seen_versions.append(req_ver)
                _t, _comm, p = snmp._read_tlv(seq, p)
                ptag, pdu, _ = snmp._read_tlv(seq, p)
                seen_pdus.append(ptag)
                _t, rid_raw, p = snmp._read_tlv(pdu, 0)
                req_id = snmp._decode_int(rid_raw)
                _t, _e, p = snmp._read_tlv(pdu, p)
                _t, _i, p = snmp._read_tlv(pdu, p)
                _t, vbs, _ = snmp._read_tlv(pdu, p)
                _t, item, _ = snmp._read_tlv(vbs, 0)
                _t, oid_raw, _ = snmp._read_tlv(item, 0)
                oid = snmp._decode_oid(oid_raw)
                def reply(oids_vals, err=0):
                    vb = []
                    for o, val in oids_vals:
                        if val is None:
                            vtlv = snmp._tlv(snmp._TAG_NULL, b"")
                        elif isinstance(val, bytes):
                            vtlv = snmp._tlv(snmp._TAG_OCTETS, val)
                        else:
                            vtlv = snmp._tlv(snmp._TAG_INT, snmp._enc_int(val))
                        vb.append(snmp._tlv(0x30, snmp.encode_oid(o) + vtlv))
                    resp_pdu = snmp._tlv(snmp._PDU_RESPONSE,
                                         snmp._tlv(snmp._TAG_INT, snmp._enc_int(req_id))
                                         + snmp._tlv(snmp._TAG_INT, snmp._enc_int(err))
                                         + snmp._tlv(snmp._TAG_INT, b"\x00")
                                         + snmp._tlv(0x30, b"".join(vb)))
                    resp = snmp._tlv(0x30, snmp._tlv(snmp._TAG_INT, snmp._enc_int(req_ver))
                                     + snmp._tlv(snmp._TAG_OCTETS, b"public") + resp_pdu)
                    srv.sendto(resp, addr)
                if ptag == snmp._PDU_GET:
                    if oid in data:
                        reply([(oid, data[oid])])
                    else:
                        reply([(oid, None)], err=2)  # noSuchName
                else:
                    keys = sorted(k for k in data if k > oid)
                    if keys:
                        reply([(keys[0], data[keys[0]])])
                    else:
                        reply([(oid, None)], err=2)

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            c = snmp.SnmpClient("127.0.0.1", port=port, timeout=1.0, retries=0, version=0)
            self.assertEqual(c.get(sensors.OID_SNR_ERD_TEMPERATURE), 24)
            self.assertIsNone(c.get(sensors.OID_SNR_ERD_HUMIDITY))
            self.assertEqual(c.get(sensors.OID_SNR_ERD_VOLTAGE), 505)
            got = dict(c.walk("1.3.6.1.2.1.1"))
            self.assertEqual(got, {snmp.OID_SYS_DESCR: b"SNR ERD-2S",
                                   snmp.OID_SYS_NAME: b"SNR ERD-2.3"})
            self.assertEqual(set(seen_versions), {0})
            self.assertIn(snmp._PDU_GETNEXT, seen_pdus)
            self.assertNotIn(snmp._PDU_GETBULK, seen_pdus)
        finally:
            stop.set()
            srv.close()
            th.join(2)


class SensorStorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_update_hides_secrets_and_preserves_community(self):
        ok, msg, sid = self.st.add_sensor({
            "ip": "10.0.0.50", "name": "Северная", "location": "Северная",
            "community": "secret", "snmp_version": "2c"})
        self.assertTrue(ok, msg)
        ok, msg, sid2 = self.st.add_sensor({"ip": "10.0.0.50"})
        self.assertFalse(ok)
        self.assertIn("уже добавлен", msg)
        lst = self.st.sensors()
        self.assertEqual(len(lst), 1)
        self.assertNotIn("community", lst[0])
        self.assertEqual(self.st.get_sensor(sid, secrets=False).get("community"), None)
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["community"], "secret")
        ok, msg = self.st.update_sensor(sid, {"name": "Серверная", "location": "Серверная",
                                               "community": ""})
        self.assertTrue(ok, msg)
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["community"], "secret")
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["name"], "Серверная")
        ok, msg = self.st.update_sensor(sid, {"community": "new-secret"})
        self.assertTrue(ok, msg)
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["community"], "new-secret")
        ok, msg = self.st.update_sensor(sid, {"ip": "bad"})
        self.assertFalse(ok)
        self.assertEqual(self.st.add_sensor({"ip": "10.0.0.51"})[0], True)
        self.assertFalse(self.st.update_sensor(sid, {"ip": "10.0.0.51"})[0])
        self.assertFalse(self.st.update_sensor(999999, {"name": "x"})[0])

    def test_save_poll_and_error_keeps_last_values(self):
        _, _, sid = self.st.add_sensor({"ip": "10.0.0.50", "name": "Северная"})
        self.st.save_sensor_poll(sid, {"model": "SNR ERD-2.3", "sys_name": "SNR ERD-2.3",
                                       "temperature": 22.5, "humidity": 48.0, "voltage": 5.1})
        row = self.st.get_sensor(sid, secrets=False)
        self.assertEqual((row["temperature"], row["humidity"], row["voltage"]),
                         (22.5, 48.0, 5.1))
        self.assertIsNotNone(row["last_seen"])
        self.assertIsNone(row["last_error"])
        self.st.set_sensor_error(sid, "timed out")
        row = self.st.get_sensor(sid, secrets=False)
        self.assertEqual(row["last_error"], "timed out")
        self.assertEqual((row["temperature"], row["humidity"]), (22.5, 48.0))
        self.assertTrue(self.st.delete_sensor(sid))
        self.assertEqual(self.st.sensors(), [])

    def test_service_poll_saves_values_and_error(self):
        from unittest import mock
        _, _, sid = self.st.add_sensor({"ip": "10.0.0.50", "community": "secret"})
        cfg = Config()
        svc = ScanService(cfg, self.st)
        with mock.patch("ipmi_scanner.service.sensors.poll",
                        return_value={"model": "SNR ERD-2.3", "sys_name": "SNR ERD-2.3",
                                      "temperature": 21.0, "humidity": 40.0, "voltage": None}) as p:
            svc._poll_one_sensor(sid)
        self.assertEqual(p.call_args[0][0]["community"], "secret")
        self.assertEqual(self.st.sensors()[0]["temperature"], 21.0)
        with mock.patch("ipmi_scanner.service.sensors.poll", side_effect=snmp.SnmpError("timed out")):
            svc._poll_one_sensor(sid)
        row = self.st.sensors()[0]
        self.assertEqual(row["last_error"], "timed out")
        self.assertEqual(row["temperature"], 21.0)


class WebSensorsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config()
        self.cfg.sensors.timeout = 0.1
        self.cfg.sensors.retries = 0
        self.st = Storage(os.path.join(self.tmp.name, "t.db"))
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
            self.cfg, self.st, ScanService(self.cfg, self.st)))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, (json.loads(data) if data else {})

    def test_sensors_api(self):
        data = self.call("GET", "/api/sensors")[1]
        self.assertEqual(data["sensors"], [])
        st, r = self.call("POST", "/api/sensors", {
            "ip": "10.0.0.50", "name": "Северная", "location": "Северная",
            "community": "sensor-secret", "snmp_version": "2c"})
        self.assertEqual((st, r["ok"]), (200, True))
        sid = r["id"]
        st, r = self.call("POST", "/api/sensors", {"ip": "10.0.0.50"})
        self.assertEqual(st, 400)
        data = self.call("GET", "/api/sensors")[1]
        s = data["sensors"][0]
        self.assertEqual((s["ip"], s["name"], s["location"]), ("10.0.0.50", "Северная", "Северная"))
        self.assertNotIn("community", s)
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["community"], "sensor-secret")
        status = self.call("GET", "/api/status")[1]
        self.assertIn("polling_sensors", status)
        self.assertEqual(status["sensor_interval_minutes"], 5)
        st, r = self.call("POST", "/api/sensors/update", {
            "id": sid, "name": "SNR ERD-2.3", "location": "Северная", "community": ""})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.st.get_sensor(sid, secrets=True)["community"], "sensor-secret")
        self.assertEqual(self.call("GET", "/api/sensors")[1]["sensors"][0]["name"], "SNR ERD-2.3")
        st, r = self.call("POST", "/api/sensors/poll", {"id": sid})
        self.assertEqual((st, r["ok"]), (200, True))
        st, r = self.call("POST", "/api/sensors/poll", {"id": "x"})
        self.assertEqual(st, 400)
        st, r = self.call("POST", "/api/sensors/update", {"id": sid, "ip": "bad"})
        self.assertEqual((st, r["ok"]), (400, False))
        st, r = self.call("POST", "/api/sensors/update", {"name": "no-id"})
        self.assertEqual((st, r["ok"]), (400, False))
        st, r = self.call("POST", "/api/sensors/delete", {"id": sid})
        self.assertEqual((st, r["ok"]), (200, True))
        self.assertEqual(self.call("GET", "/api/sensors")[1]["sensors"], [])


if __name__ == "__main__":
    unittest.main()
