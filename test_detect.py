import unittest

import detect

RULES = {"com", "ar", "com.ar", "de", "co.uk", "uk", "xyz", "info", "dev", "pages.dev", "*.ck", "!www.ck"}


def level(host):
    return detect.check(host, RULES)[0]


class Detect(unittest.TestCase):
    def test_owner(self):
        for host, owner in (("a.b.example.co.uk", "example.co.uk"), ("x.y.pages.dev", "y.pages.dev"), ("a.b.c.ck", "b.c.ck"),
                            ("a.www.ck", "www.ck"), ("example.com", "example.com"), ("a.b.unknown", "b.unknown")):
            self.assertEqual(detect.registered(host, RULES), owner)

    def test_imitations(self):
        for host in ("sparkasse-pushtan.info", "sparkasselogin.com", "sparkasse.de.kunden.xyz", "paypa1.com", "dhl-paket-zoll.com",
                     "commerzbank.anmeldung-id.xyz", "xn--sprkasse-26g.com", "login.volksbamk.com", "*.dhl.tracking.pages.dev",
                     "deutsche-bank-konto.com", "www.sparkasse-de-login.xyz"):
            self.assertEqual(level(host), "HIGH", host)

    def test_official_and_unrelated(self):
        for host in ("www.sparkasse.de", "login.paypal.com", "tracking.dhl.de", "dhl.xyz", "example.com", "startups.com", "hermes.xyz",
                     "ups-and-downs.com", "ing.com", "tan.com"):
            self.assertIsNone(level(host), host)

    def test_unclear_goes_to_a_person(self):
        for host in ("sparkasse-koeln.de", "volksbank-arena.de", "sparkase.com", "sparkassenversicherung.de", "santander.com.ar"):
            self.assertEqual(level(host), "REVIEW", host)


if __name__ == "__main__":
    unittest.main()
