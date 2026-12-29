import unittest

import model
import watch


class Reading(unittest.TestCase):
    def test_tile_path(self):
        self.assertEqual(watch.tile_path(5), "005")
        self.assertEqual(watch.tile_path(1234067), "x001/x234/067")

    def test_names(self):
        tile = b'{"Timestamp":7,"DNS":["*.Example.com","example.com","a.example.com"]}\n{"Timestamp":8,"Subject":{}}\n'
        self.assertEqual(list(watch.names(tile)), [(7, {"example.com", "a.example.com"}), (8, set())])


class Model(unittest.TestCase):
    def test_recognises_the_next_name_of_a_campaign(self):
        bad = [(f"offer-{n}{n + 3}.sbs", f"offer-{n}{n + 3}.sbs") for n in range(100, 160)]
        good = [(f"{a}{b}.com", f"{a}{b}.com") for a in ("garden", "music", "travel", "bakery") for b in ("shop", "house", "blog", "club", "berlin")] * 3
        weights = model.train(good, bad)
        self.assertGreater(model.score(weights, "offer-987654.sbs", "offer-987654.sbs"), 0)
        self.assertLess(model.score(weights, "www.gardenclub.com", "gardenclub.com"), 0)


if __name__ == "__main__":
    unittest.main()
