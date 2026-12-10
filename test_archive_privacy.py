import json
import unittest
from unittest.mock import patch

from archive_store import reject_sensitive_archive, write_archive


class ArchivePrivacyTests(unittest.TestCase):
    def test_sensitive_fields(self):
        for field in ("password", "access_token", "refresh_token", "client_secret", "api_key"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    reject_sensitive_archive(json.dumps({field: "synthetic-test-value"}).encode())

    def test_private_key_marker(self):
        with self.assertRaises(ValueError):
            reject_sensitive_archive(b'{"note":"-----BEGIN PRIVATE KEY-----"}')

    def test_bearer_marker(self):
        with self.assertRaises(ValueError):
            reject_sensitive_archive(b'{"note":"Bearer syntheticexample123456789"}')

    def test_normal_guidance(self):
        reject_sensitive_archive(b'{"title":"Review browser security settings"}')

    def test_empty_field(self):
        reject_sensitive_archive(b'{"password":""}')

    @patch("archive_store.configuration")
    def test_reject_before_database_connection(self, configuration):
        with self.assertRaises(ValueError):
            write_archive(0, [{"password": "synthetic-test-value"}])
        configuration.assert_not_called()


if __name__ == "__main__":
    unittest.main()
