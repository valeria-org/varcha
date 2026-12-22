"""CPython 3.12 monitoring event mapping and resolution tests."""
import unittest

import varcha as v


class PythonMonitoringTests(unittest.TestCase):
    def test_monitoring_event_mapping(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312-monitored")
        # Ordinary RESUME returns no monitoring wrapper event.
        ev = v.python_monitoring_event(p, 0x97, 0)
        self.assertEqual(int(ev), 0)
        base = bytes([0x97, 0x00, 0x79, 0x00])
        resolved = v.python_resolve_monitoring(p, base, base, 0)
        self.assertEqual(resolved, base)


if __name__ == "__main__":
    unittest.main()
