"""Live wiring: readings from computers laid over the inventory (wiring.py). No server, no real sockets."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ["HM_SITE"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "site.json")   # never the real house
import wiring  # noqa: E402

INV = {"devices": [
    {"id": "imac", "name": "iMac", "kind": "computer", "zone": "desk", "probe": {"type": "self"},
     "portMap": {"usb-c-1": "tb-1", "usb-c-2": "tb-2"}, "ports": [{"id": "tb-1", "label": "Rear 1"}, {"id": "tb-2", "label": "Rear 2"}]},
    {"id": "laptop", "name": "Laptop", "kind": "computer", "zone": "desk", "probe": {"type": "ping"}, "ports": []},
    {"id": "kvm", "name": "KVM", "kind": "kvm", "probe": {"type": "usb", "vendorId": "0x0bda", "productId": "0x5411"}},
    {"id": "dock", "name": "Dock", "kind": "hub", "probe": {"type": "none"}},
    {"id": "screen", "name": "Screen", "kind": "display", "probe": {"type": "display", "match": "U3223QE"}},
    {"id": "deck", "name": "Mic", "kind": "peripheral", "probe": {"type": "usb", "vendorId": "0x1235", "productId": "0x8211"}},
], "links": [
    {"id": "l-tower-kvm", "from": "imac:tb-1", "to": "kvm:pc1", "cable": "usb-c", "carries": ["video", "usb"]},
    {"id": "l-kvm-screen", "from": "kvm:out", "to": "screen:in", "cable": "hdmi", "carries": ["video"]},
    {"id": "l-kvm-deck", "from": "kvm:usb-1", "to": "deck:usb", "cable": "usb"},
    {"id": "l-laptop-dock", "from": "laptop:usbc-1", "to": "dock:host", "cable": "usb-c", "verified": "plan"},
    {"id": "l-dock-kvm", "from": "dock:hdmi", "to": "kvm:pc2-hdmi", "cable": "hdmi", "carries": ["video"], "verified": "plan"},
]}
HUB = [{"vendorId": "0bda", "productId": "0411", "name": "USB3.1 Hub", "hub": True}, {"vendorId": "0bda", "productId": "5411", "name": "USB2.1 Hub", "hub": True}]
MINI = {"ports": [{"type": "usb-c", "n": 2, "active": True, "usb": HUB, "display": {"name": "UltraSharp U3223QE"}}],
        "usb": [{"vendorId": "05ac", "productId": "800b", "name": "USB2 Hub", "builtIn": True, "parent": None},
                {"vendorId": "0bda", "productId": "5411", "name": "USB2.1 Hub", "parent": None},
                {"vendorId": "1235", "productId": "8211", "name": "Mic", "parent": 1},
                {"vendorId": "0bda", "productId": "0411", "name": "USB3.1 Hub", "parent": None}]}


def fresh():
    return {"rev": 0, "hosts": {}, "learned": {}, "applied": {}}


def link(inv, lid):
    return next(l for l in inv["links"] if l["id"] == lid)


class Wiring(unittest.TestCase):
    def test_own_sockets_correct_the_port_and_invent_nothing(self):
        st = fresh()
        wiring.update_host(st, INV, "imac", MINI, "local")
        out = wiring.apply(INV, st)
        self.assertEqual(link(out, "l-tower-kvm")["from"], "imac:tb-2")
        self.assertTrue(link(out, "l-tower-kvm").get("corrected"))
        self.assertFalse(link(out, "l-tower-kvm").get("moved"))
        self.assertEqual(link(out, "l-kvm-deck")["from"], "kvm:usb-1")
        self.assertTrue(link(out, "l-kvm-screen")["observed"]["present"])
        self.assertEqual([d["id"] for d in out["devices"] if d.get("dynamic")], [])     # the hub's other half is the KVM
        self.assertEqual(INV["links"][0]["from"], "imac:tb-1")                       # the inventory itself is untouched

    def test_peripheral_moved_to_the_computer(self):
        st = fresh()
        obs = {"ports": [{"type": "usb-c", "n": 1, "active": True, "usb": [{"vendorId": "1235", "productId": "8211", "name": "Mic"}]}],
               "usb": [{"vendorId": "1235", "productId": "8211", "name": "Mic", "parent": None}]}
        wiring.update_host(st, INV, "imac", obs, "local")
        out = wiring.apply(INV, st)
        l = link(out, "l-kvm-deck")
        self.assertEqual(l["from"], "imac:tb-1")
        self.assertTrue(l["moved"])
        self.assertEqual(l["declared"]["from"], "kvm:usb-1")
        ev = wiring.diff_events(INV, out, st)
        self.assertTrue(any(e[0] == "l-kvm-deck" and e[2] == "wiring-moved" for e in ev))
        self.assertEqual(wiring.diff_events(INV, wiring.apply(INV, st), st), [])         # said once

    def test_hdmi_straight_into_the_laptop_and_back(self):
        st = fresh()
        wiring.update_host(st, INV, "imac", MINI, "local")
        direct = {"ports": [{"type": "hdmi", "n": 1, "active": True, "usb": [], "display": {"name": "UltraSharp U3223QE"}}], "usb": []}
        wiring.update_host(st, INV, "laptop", direct, "report")
        out = wiring.apply(INV, st)
        l = link(out, "l-dock-kvm")
        self.assertEqual((l["from"], l["to"]), ("laptop:hdmi-1", "kvm:pc2-hdmi"))
        self.assertTrue(l["moved"])
        self.assertIn("hdmi-1", [p["id"] for p in next(d for d in out["devices"] if d["id"] == "laptop")["ports"]])
        self.assertEqual(link(out, "l-tower-kvm")["from"], "imac:tb-2")               # the other computer's cable stays put
        via_dock = {"ports": [{"type": "usb-c", "n": 2, "active": True, "usb": [{"vendorId": "2109", "productId": "0817", "name": "USB3.0 Hub", "hub": True}],
                               "display": {"name": "UltraSharp U3223QE"}}],
                    "usb": [{"vendorId": "2109", "productId": "0817", "name": "USB3.0 Hub", "parent": None}]}
        wiring.update_host(st, INV, "laptop", via_dock, "report")
        out = wiring.apply(INV, st)
        l = link(out, "l-dock-kvm")
        self.assertEqual(l["from"], "dock:hdmi")
        self.assertFalse(l.get("moved"))
        self.assertEqual(st["learned"]["dock"], [["2109", "0817"]])                      # the dock's USB id is remembered

    def test_unknown_usb_device_appears_and_goes(self):
        st = fresh()
        obs = {"ports": [{"type": "usb-c", "n": 1, "active": True, "usb": [{"vendorId": "1234", "productId": "abcd", "name": "Stick"}]}],
               "usb": [{"vendorId": "1234", "productId": "abcd", "name": "Stick", "vendor": "Acme", "parent": None}]}
        wiring.update_host(st, INV, "imac", obs, "local")
        out = wiring.apply(INV, st)
        self.assertIn("usb-1234-abcd", [d["id"] for d in out["devices"]])
        self.assertEqual(link(out, "o-usb-1234-abcd")["from"], "imac:tb-1")
        wiring.diff_events(INV, out, st)
        wiring.update_host(st, INV, "imac", {"ports": [], "usb": []}, "local")
        out = wiring.apply(INV, st)
        self.assertNotIn("usb-1234-abcd", [d["id"] for d in out["devices"]])
        self.assertTrue(any(e[2] == "wiring-gone" for e in wiring.diff_events(INV, out, st)))

    def test_unplugged_inventory_device_keeps_its_last_place(self):
        st = fresh()
        wiring.update_host(st, INV, "imac", MINI, "local")
        wiring.update_host(st, INV, "imac", {"ports": [], "usb": []}, "local")
        out = wiring.apply(INV, st)
        self.assertEqual(link(out, "l-tower-kvm")["from"], "imac:tb-2")
        self.assertFalse(link(out, "l-tower-kvm")["observed"]["present"])

    def test_hub_chip_inside_another_device_is_not_the_kvm(self):
        # The KVM's hub chip id (0bda:5411) turns up three hubs deep inside something else: that is the other
        # device's own hub, so the KVM is not here and keeps only its last place, marked gone.
        st = fresh()
        wiring.update_host(st, INV, "imac", MINI, "local")
        tree = [{"vendorId": "2095", "productId": "2001", "name": "USB2.0 Hub", "parent": None},
                {"vendorId": "2109", "productId": "2822", "name": "USB2.0 Hub", "parent": 0},
                {"vendorId": "0bda", "productId": "5411", "name": "USB2.1 Hub", "parent": 1},
                {"vendorId": "0bda", "productId": "0411", "name": "USB3.1 Hub", "parent": 1}]
        obs = {"ports": [{"type": "usb-c", "n": 1, "active": True, "usb": [tree[0]]}], "usb": tree}
        new = wiring.update_host(st, INV, "imac", obs, "local")
        self.assertFalse(new["attach"]["kvm"]["present"])
        self.assertEqual(new["attach"]["usb-0bda-5411"]["parent"], "usb-2109-2822")
        self.assertNotIn("kvm", st.get("learned") or {})

    def test_hub_chip_under_the_device_the_inventory_names_is_recognised(self):
        inv = dict(INV, links=INV["links"] + [{"id": "l-dock-kvm-usb", "from": "dock:usba-1", "to": "kvm:pc1", "cable": "usb"}])
        st = fresh()
        st["learned"] = {"dock": [["2109", "0817"]]}
        tree = [{"vendorId": "2109", "productId": "0817", "name": "USB3.0 Hub", "parent": None},
                {"vendorId": "0bda", "productId": "5411", "name": "USB2.1 Hub", "parent": 0}]
        obs = {"ports": [{"type": "usb-c", "n": 1, "active": True, "usb": [tree[0]]}], "usb": tree}
        new = wiring.update_host(st, inv, "imac", obs, "local")
        self.assertEqual(new["attach"]["kvm"]["parent"], "dock")
        self.assertTrue(new["attach"]["kvm"]["present"])

    def test_report_is_cut_down(self):
        import reporters
        c = reporters.clean({"a" * 100: "x" * 500, "l": list(range(500)), "deep": {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}, "o": object()})
        self.assertTrue(all(len(k) <= 40 for k in c))
        self.assertEqual(len(c["l"]), 96)
        self.assertIsNone(c["o"])


if __name__ == "__main__":
    unittest.main()
