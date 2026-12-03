import unittest

from pqc_check.algorithms import classify_host_key, classify_kex


class AlgorithmTest(unittest.TestCase):
    def test_kex(self):
        for name in ("mlkem768x25519-sha256", "mlkem768nistp256-sha256",
                     "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"):
            self.assertEqual(classify_kex(name), "hybrid_pq", name)
        self.assertEqual(classify_kex("curve25519-sha256"), "classical")
        self.assertEqual(classify_kex("diffie-hellman-group14-sha1"), "classical")

    def test_unknown_names_are_not_guessed(self):
        self.assertEqual(classify_kex("mlkem1024x448-sha512"), "unknown")
        self.assertEqual(classify_host_key("ssh-mldsa65-ed448"), "unknown")

    def test_none_when_not_selected(self):
        self.assertIsNone(classify_kex(None))
        self.assertIsNone(classify_host_key(None))

    def test_host_key(self):
        self.assertEqual(classify_host_key("ssh-mldsa44-ed25519"), "hybrid_pq")
        self.assertEqual(classify_host_key("ssh-ed25519"), "classical")
        self.assertEqual(classify_host_key("rsa-sha2-512"), "classical")


if __name__ == "__main__":
    unittest.main()
