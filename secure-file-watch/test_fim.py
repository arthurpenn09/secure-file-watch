import os
import shutil
import tempfile
import unittest
from fim import calculate_hash, create_baseline, check_integrity


class TestFIM(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.baseline_file = os.path.join(self.test_dir, "test_baseline.json")

        self.file1 = os.path.join(self.test_dir, "config.txt")
        with open(self.file1, "w") as f:
            f.write("port=8080\n")

        self.file2 = os.path.join(self.test_dir, "data.csv")
        with open(self.file2, "w") as f:
            f.write("user,score\nadmin,100\n")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_hash_calculation(self):
        h = calculate_hash(self.file1)
        self.assertIsNotNone(h)
        self.assertEqual(len(h), 64)

    def test_intact_baseline(self):
        create_baseline(self.test_dir, self.baseline_file)
        results = check_integrity(self.test_dir, self.baseline_file)
        self.assertTrue(results['clean'])
        self.assertEqual(len(results['modified']), 0)

    def test_detect_modified_file(self):
        create_baseline(self.test_dir, self.baseline_file)

        # change file content
        with open(self.file1, "a") as f:
            f.write("injected_line=true\n")

        results = check_integrity(self.test_dir, self.baseline_file)
        self.assertFalse(results['clean'])
        self.assertEqual(len(results['modified']), 1)
        self.assertEqual(results['modified'][0]['path'], "config.txt")

    def test_detect_new_file(self):
        create_baseline(self.test_dir, self.baseline_file)

        # create a new file
        new_file = os.path.join(self.test_dir, "extra.txt")
        with open(new_file, "w") as f:
            f.write("new content")

        results = check_integrity(self.test_dir, self.baseline_file)
        self.assertFalse(results['clean'])
        self.assertIn("extra.txt", results['new'])

    def test_detect_deleted_file(self):
        create_baseline(self.test_dir, self.baseline_file)

        # delete a file
        os.remove(self.file2)

        results = check_integrity(self.test_dir, self.baseline_file)
        self.assertFalse(results['clean'])
        self.assertIn("data.csv", results['deleted'])


if __name__ == '__main__':
    unittest.main()
