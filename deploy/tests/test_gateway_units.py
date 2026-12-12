"""Model unit dependencies without starting or installing services."""
from configparser import ConfigParser
from pathlib import Path
import unittest


class GatewayUnits(unittest.TestCase):
    def test_worker_stop_and_epoch_restart_contract(self):
        units = Path(__file__).resolve().parents[1] / "systemd"
        for name, bound in (("browser-gateway", True), ("browser-gateway-independent", False)):
            with self.subTest(name=name):
                unit = ConfigParser(interpolation=None)
                unit.read(units / (name + ".service"))
                worker = "browser-worker.service"
                dependencies = unit["Unit"]
                self.assertIn(worker, dependencies["After"].split())
                self.assertEqual(worker in dependencies.get("BindsTo", "").split(), bound)
                self.assertEqual(worker in dependencies.get("Requires", "").split(), bound)
                self.assertEqual(unit["Service"]["Restart"], "no")
                if not bound:
                    self.assertIn(worker, dependencies["Wants"].split())
                    self.assertIn("browser-gateway.service", dependencies["Conflicts"].split())
