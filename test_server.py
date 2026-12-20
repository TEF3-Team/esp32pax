import os
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

test_directory = tempfile.TemporaryDirectory()
os.environ["PAX_MEMORY_PATH"] = os.path.join(test_directory.name, "memory.json")
os.environ["MONGO_URI"] = ""
os.environ["PAX_API_TOKEN"] = ""
os.environ["ENABLE_OMNISTATUS"] = "0"
os.environ["ENABLE_TELEGRAM"] = "0"
os.environ["ENABLE_LOCAL_ANALYSIS"] = "1"
os.environ["ENABLE_REALTIME_ALERTS"] = "0"
os.environ["ALERT_ON_CROWD"] = "1"
os.environ["ALERT_CROWD_THRESHOLD"] = "15"
os.environ["REPORT_STALE_SECONDS"] = "60"

import server


FEATURE_PAYLOAD = {
    "prox": 70,
    "rssi": -51,
    "ies": "01-32-2D-7F-BF-DD",
    "rates": "82848B960C121824",
    "xrates": "3048606C",
    "vendors": "0050F2;506F9A",
    "extcaps": "00000880000000000000",
    "htcaps": "6F0113FF00000000",
    "vhtcaps": "31718003FEFF",
    "rsn": "0100000FAC040100000FAC04",
    "extids": "23",
    "probes": 5,
    "wildcards": 5,
    "channel": 6,
    "observed_channels": "1,6,11",
}


class RadarTestCase(unittest.TestCase):
    def setUp(self):
        server.agente_memory = server.build_empty_memory()
        server.radar_data = {"pax": 0, "objetivos": [], "sweep": None}
        server.server_status["last_report_at"] = ""
        self.client = server.app.test_client()


class FingerprintTests(RadarTestCase):
    def report(self, identifier):
        return self.report_many(identifier)[0]

    def report_many(self, *identifiers):
        objectives = [dict(FEATURE_PAYLOAD, id=identifier) for identifier in identifiers]
        response = self.client.post(
            "/api/report",
            json={"pax": len(objectives), "objetivos": objectives},
        )
        self.assertEqual(response.status_code, 200)
        return server.radar_data["objetivos"]

    def test_version_is_exposed_by_status_api(self):
        response = self.client.get("/api/status")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["version"], server.APP_VERSION)
        with open("VERSION", encoding="utf-8") as version_file:
            self.assertEqual(version_file.read().strip(), server.APP_VERSION)

    def test_known_alias_matches_immediately(self):
        first = self.report("001122334455")
        second = self.report("001122334455")

        self.assertEqual(first["pattern_id"], second["pattern_id"])
        self.assertTrue(second["recurrent"])
        self.assertEqual(second["score_pct"], 100)

    def test_new_global_mac_is_not_merged_by_fingerprint(self):
        first = self.report("001122334455")
        second = self.report("041122334455")

        self.assertNotEqual(first["pattern_id"], second["pattern_id"])
        self.assertEqual(len(server.agente_memory["entities"]), 2)

    def test_random_mac_requires_two_matching_reports(self):
        original = self.report("001122334455")
        pending = self.report("021122334455")

        self.assertEqual(original["pattern_id"], pending["pattern_id"])
        self.assertTrue(pending["association_pending"])
        self.assertNotIn(
            "021122334455",
            server.agente_memory["entities"][original["pattern_id"]]["aliases"],
        )

        confirmed = self.report("021122334455")
        self.assertFalse(confirmed["association_pending"])
        self.assertTrue(confirmed["rotated"])
        self.assertIn(
            "021122334455",
            server.agente_memory["entities"][original["pattern_id"]]["aliases"],
        )

    def test_ambiguous_fingerprint_is_not_associated(self):
        self.report("001122334455")
        self.report("041122334455")
        ambiguous = self.report("021122334455")

        self.assertFalse(ambiguous["association_pending"])
        self.assertEqual(len(server.agente_memory["entities"]), 3)

    def test_macs_in_same_sweep_are_never_the_same_device(self):
        original = self.report("001122334455")

        # Mismo modelo de telefono, otra persona: ambas MAC en el mismo barrido.
        for _ in range(3):
            same, other = self.report_many("001122334455", "021122334455")
            self.assertEqual(same["pattern_id"], original["pattern_id"])
            self.assertNotEqual(other["pattern_id"], original["pattern_id"])
            self.assertFalse(other["association_pending"])

        self.assertNotIn(
            "021122334455",
            server.agente_memory["entities"][original["pattern_id"]]["aliases"],
        )

    def test_same_sweep_exclusion_does_not_depend_on_order(self):
        original = self.report("001122334455")

        other, same = self.report_many("021122334455", "001122334455")

        self.assertEqual(same["pattern_id"], original["pattern_id"])
        self.assertNotEqual(other["pattern_id"], original["pattern_id"])
        self.assertFalse(other["association_pending"])

    def test_two_new_random_macs_in_one_sweep_get_two_entities(self):
        first, second = self.report_many("021122334455", "061122334455")

        self.assertNotEqual(first["pattern_id"], second["pattern_id"])

    def test_common_values_weigh_less_than_rare_values(self):
        memory = server.build_empty_memory()
        for index in range(8):
            entity = server.create_entity(memory, f"00000000000{index}", "P", {
                "ies": f"01-32-{index:02X}",
                "rates": "02040B16",           # todos iguales
                "xrates": "0C1218243048606C",  # todos iguales
                "htcaps": f"{index:02X}0017FF00000000",
            })
            entity["features"] = dict(entity["features"])
        stats = server.build_feature_stats(memory)
        stored = memory["entities"]["PT-0001"]["features"]
        only_common = {
            "ies": "01-32-AA",
            "rates": "02040B16",
            "xrates": "0C1218243048606C",
            "htcaps": "AA0017FF00000000",
        }

        plain, plain_strong = server.compare_feature_details(only_common, stored)
        weighted, weighted_strong = server.compare_feature_details(only_common, stored, stats)

        self.assertLess(weighted, plain)
        self.assertIn("rates", plain_strong)
        self.assertNotIn("rates", weighted_strong)
        self.assertNotIn("xrates", weighted_strong)

    def test_rarity_is_off_with_small_population(self):
        memory = server.build_empty_memory()
        server.create_entity(memory, "000000000001", "P", {"rates": "02040B16"})
        stats = server.build_feature_stats(memory)

        self.assertEqual(server.rarity_factor(stats, "rates", "02040B16"), 1.0)

    def test_consensus_resists_one_outlier(self):
        sample_a = {"ies": "01-32", "rates": "8284"}
        sample_b = {"ies": "01-7F", "rates": "0C12"}

        consensus = server.consensus_features([sample_a, sample_a, sample_b])

        self.assertEqual(consensus["ies"], "01-32")
        self.assertEqual(consensus["rates"], "8284")

    def test_schema_two_memory_is_upgraded(self):
        upgraded = server.upgrade_memory({
            "schema_version": 2,
            "next_entity_seq": 2,
            "entities": {
                "PT-0001": {
                    "entity_id": "PT-0001",
                    "features": {"ies": "01-32", "rates": "8284"},
                }
            },
        })

        self.assertEqual(upgraded["schema_version"], 3)
        self.assertEqual(len(upgraded["entities"]["PT-0001"]["feature_samples"]), 1)
        self.assertEqual(upgraded["entities"]["PT-0001"]["features"]["ies"], "01-32")


class SweepTests(RadarTestCase):
    def post(self, payload, age_ms=None):
        headers = {} if age_ms is None else {"X-Pax-Age-Ms": str(age_ms)}
        return self.client.post("/api/report", json=payload, headers=headers)

    def data(self):
        return self.client.get("/api/data").get_json()

    def test_home_estimate_uses_the_configured_threshold(self):
        rows = [{"id": "001122334451", "prox": 59}, {"id": "001122334452", "prox": 60},
                {"id": "001122334453"}]
        for threshold, expected in [(60, [False, True, None]), (70, [False, False, None])]:
            with self.subTest(threshold=threshold), patch.object(server, "HOME_PROX_THRESHOLD", threshold):
                self.assertEqual(self.post({"objetivos": rows}).status_code, 200)
                data = self.data()
                self.assertEqual([o["home_estimate"] for o in data["objetivos"]], expected)
                self.assertEqual(data["status"]["home_prox_threshold"], threshold)
                self.assertFalse(data["sweep"]["age_known"])

    def test_repeated_address_contributes_one_observation(self):
        rows = [{"id": "00112233AABB", "rssi": -75}, {"id": "00:11:22:33:aa:bb", "rssi": -52}]
        self.assertEqual(self.post({"pax": 19, "objetivos": rows}).status_code, 200)
        data = self.data()
        self.assertEqual(data["pax"], 1)
        self.assertEqual(data["objetivos"][0]["rssi"], -52)
        self.assertEqual(data["recent"][0]["seen_count"], 1)
        self.assertEqual(data["sweep"]["alerts"], [])

    def test_retry_after_reloading_memory_does_not_repeat_visits_or_events(self):
        report = {"esp_id": "nodo-1", "report_id": "ciclo-1", "objetivos": [{"id": "001122334455"}]}
        with patch.object(server, "save_omnistatus_event", return_value=(True, "saved")) as events:
            self.assertEqual(self.post(report).status_code, 200)
            server.agente_memory = server.upgrade_memory(server.load_raw_memory())
            self.assertTrue(self.post(report, 3500).get_json()["duplicate"])
            self.assertEqual(self.data()["recent"][0]["seen_count"], 1)
            self.assertEqual(events.call_count, 1)
            self.assertEqual(self.post({**report, "esp_id": "nodo-2"}).status_code, 200)
            self.assertEqual(events.call_count, 2)

    def test_count_only_has_no_device_records(self):
        report = {"mode": "count", "pax": 17, "report_id": "ciclo-1", "scan_ms": 10005, "dropped_packets": 3}
        with patch.object(server, "save_omnistatus_event", return_value=(True, "saved")) as save:
            self.assertEqual(self.post(report, 2000).status_code, 200)
            event = save.call_args.args[0]
        self.assertEqual(event["type"], "pax_radar_sweep")
        self.assertEqual(event["payload"], {"alerts": ["aglomeracion"]})
        data = self.data()
        self.assertEqual((data["pax"], data["objetivos"], data["recent"]), (17, [], []))
        self.assertEqual(data["sweep"]["dropped_packets"], 3)
        self.assertEqual(data["sweep"]["scan_ms"], 10005)
        self.assertEqual(server.build_analysis_payload(1)[0]["pax"], 17)
        self.assertEqual(server.agente_memory["entities"], {})

    def test_waiting_empty_and_stale_are_distinct(self):
        start = datetime(2026, 12, 19, 12)
        with patch.object(server, "utc_now", return_value=start) as clock:
            self.assertEqual(self.data()["status"]["scan_state"], "waiting")
            self.assertEqual(self.post({"pax": 0, "objetivos": []}, 0).status_code, 200)
            self.assertEqual(self.data()["pax"], 0)
            self.assertEqual(self.data()["status"]["scan_state"], "current")
            clock.return_value += timedelta(seconds=server.REPORT_STALE_SECONDS)
            self.assertEqual(self.data()["status"]["scan_state"], "stale")
            self.assertEqual(self.client.post("/api/reset").status_code, 200)
            self.assertEqual(self.data()["status"]["scan_state"], "waiting")

    def test_delayed_capture_preserves_latest_reading_and_skips_live_alerts(self):
        now = datetime(2026, 12, 19, 12)
        with patch.object(server, "utc_now", return_value=now), patch.object(server, "ENABLE_REALTIME_ALERTS", "1"), \
             patch.object(server, "dispatch_alert") as alert:
            self.post({"mode": "count", "pax": 4}, 1000)
            self.assertEqual(self.post({"objetivos": [{"id": "001122334455", "prox": 90}]}, 120000).status_code, 200)
            data = self.data()
            self.assertEqual(data["pax"], 4)
            self.assertEqual(data["recent"][0]["seen_last"], "2026-12-19T11:58:00Z")
            alert.assert_not_called()

    def test_invalid_batch_has_no_partial_effects(self):
        good = {"id": "001122334455"}
        for body in ({"objetivos": [good, None]}, {"objetivos": [good, dict(good, prox="x")]},
                     {"mode": "count", "pax": 1, "objetivos": [good]}, {"mode": "count", "pax": -1}):
            with self.subTest(body=body):
                self.assertEqual(self.post(body).status_code, 400)
                self.assertEqual(self.data()["recent"], [])
                self.assertIsNone(self.data()["sweep"])
        self.assertEqual(self.post({"mode": "count", "pax": 1}, -1).status_code, 400)

    def test_failed_save_leaves_report_retryable(self):
        row = {"id": "001122334455"}
        self.post({"objetivos": [row]})
        report = {"report_id": "retry", "objetivos": [row]}
        with patch.object(server, "save_memory", side_effect=OSError), patch.object(server.app.logger, "exception"), \
             patch.object(server, "save_omnistatus_event") as event:
            self.assertEqual(self.post(report).status_code, 503)
            event.assert_not_called()
        self.assertEqual(self.data()["recent"][0]["seen_count"], 1)
        self.assertEqual(self.post(report).get_json(), {"status": "ok"})
        self.assertEqual(self.data()["recent"][0]["seen_count"], 2)


if __name__ == "__main__":
    unittest.main()
