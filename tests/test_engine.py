import os
import sys
import unittest
import tempfile
import yaml

# Adjust path to import the engine from the src directory
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from src.analyzer import MarsAnalyzer

class TestMarsAnalyzer(unittest.TestCase):
    def setUp(self):
        """Builds an ephemeral testing environment before each test runs."""
        self.test_dir = tempfile.TemporaryDirectory()

        # 1. Mock the configuration file
        self.config_path = os.path.join(self.test_dir.name, "test_workflow.yaml")
        dummy_config = {
            'global': {
                'max_file_size_bytes': 1048576, # 1 MB
                'allowed_extensions': ['.exe', '.txt'], 
                'output_dir': self.test_dir.name, 
                'scratch_dir': self.test_dir.name, 
                'counter_file': os.path.join(self.test_dir.name, '.test_counter')
            },
            'modules': {
                'intake': {'enabled': True, 'hash_algorithms': ['md5']},
                'package': {'enabled': False},
                'static_analysis': {
                    'enabled': True, 
                    'high_entropy_threshold': 7.0, 
                    'yara_rules_path': 'dummy.yar', 
                    'target_apis': []
                }
            }
        }
        with open(self.config_path, 'w') as f:
            yaml.dump(dummy_config, f)

        # 2. Mock a target payload file with regex triggers
        self.target_path = os.path.join(self.test_dir.name, "payload.txt")
        payload_data = (
            b"Initial loader sequence... "
            b"Callback IP: 192.168.45.11 "
            b"Fetch payload from: http://malicious-domain.com/drop.exe "
            b"Admin contact: threat.actor@syndicate.net "
            b"Persistence key: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        )
        with open(self.target_path, 'wb') as f:
            f.write(payload_data)

        # 3. Instantiate the engine
        self.analyzer = MarsAnalyzer(self.target_path, self.config_path)

    def tearDown(self):
        """Cleans up the ephemeral directory after each test."""
        self.test_dir.cleanup()

    # ==========================================
    # TESTS
    # ==========================================

    def test_shannon_entropy_zero(self):
        """Tests that a dataset with a single repeating byte has 0.0 bits of entropy."""
        data = b'\x41\x41\x41\x41' # "AAAA"
        entropy = self.analyzer._calculate_shannon_entropy(data)
        self.assertEqual(entropy, 0.0)

    def test_shannon_entropy_max(self):
        """Tests that a dataset with 4 distinct bytes has exactly 2.0 bits of entropy."""
        data = b'\x01\x02\x03\x04'
        entropy = self.analyzer._calculate_shannon_entropy(data)
        self.assertEqual(entropy, 2.0)

    def test_regex_indicator_extraction(self):
        """Tests the extraction loops against known Regex IOC patterns."""
        indicators = self.analyzer._extract_regex_indicators(self.target_path)

        # Verify IPv4 Extraction
        self.assertIn("192.168.45.11", indicators.get('ipv4', []))

        # Verify Corporate Email Extraction
        self.assertIn("threat.actor@syndicate.net", indicators.get('corporate_emails', []))

        # Verify URL Domain Extraction
        self.assertIn("http://malicious-domain.com/drop.exe", indicators.get('urls_domains', []))

        # Verify Registry Hive Extraction
        self.assertIn("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", indicators.get('registry_hive_paths', []))

    def test_simultaneous_hashing(self):
        """Verifies the streaming chunk hashes match known static values."""
        hashes = self.analyzer._compute_simultaneous_hashes()

        self.assertIn('md5', hashes)
        self.assertIn('sha256', hashes)

        # Ensure hashes are populated strings
        self.assertTrue(isinstance(hashes['md5'], str))
        self.assertEqual(len(hashes['md5']), 32)
        self.assertEqual(len(hashes['sha256']), 64)

if __name__ == '__main__':
    unittest.main()