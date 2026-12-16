#!/usr/bin/env python3
"""
Unit tests for hardened scripts/csv-corrector/csv_corrector.py (Member 02 / R2 Policy 5.6 & 5.7)
Owner: Madhumalka W.K. (225067V)
"""
import hashlib
import os
import tempfile
import unittest

import csv_corrector as cc


class TestCsvCorrectorSecurity(unittest.TestCase):
    def test_prisma_enum_sync(self):
        self.assertIn('on_backorder', cc.SCHEMAS['products']['enums']['status'])
        self.assertNotIn('on-backorder', cc.SCHEMAS['products']['enums']['status'])
        mv_types = cc.SCHEMAS['stock-movements']['enums']['movementType']
        for required_type in ('pre_deployment', 'post_deployment', 'repair_out', 'repair_return', 'defective', 'found', 'moved_to_department'):
            self.assertIn(required_type, mv_types)
        self.assertNotIn('deployment', mv_types)
        self.assertNotIn('repair', mv_types)

    def test_rejects_negative_and_unparseable_counts_no_silent_default(self):
        with self.assertRaises(cc.CsvValidationError):
            cc.convert_inventory_list([
                {'Description': 'Switch', 'Serial Number': 'SN-1', 'Count': 'abc', 'Model Number': 'M1'},
            ])
        with self.assertRaises(cc.CsvValidationError):
            cc.convert_inventory_list([
                {'Description': 'Switch', 'Serial Number': 'SN-2', 'Count': '-5', 'Model Number': 'M1'},
            ])

    def test_omits_colliding_csv_0001_ids(self):
        sections = cc.convert_inventory_list([
            {'Description': 'Router', 'Serial Number': 'SN-10', 'Count': '3', 'Model Number': 'R1', 'Status': 'on-backorder'},
        ])
        self.assertNotIn('id', sections['products']['fieldnames'])
        self.assertEqual(sections['products']['rows'][0]['status'], 'on_backorder')
        self.assertEqual(sections['products']['rows'][0]['currentStock'], '3')

    def test_enforces_unique_fields_duplicate_detection(self):
        rows = [
            {'sku': 'SKU-001', 'name': 'A', 'categoryId': 'cat-1', 'unit': 'pcs', 'currentStock': '5', 'lowStockThreshold': '2'},
            {'sku': 'SKU-001', 'name': 'B', 'categoryId': 'cat-1', 'unit': 'pcs', 'currentStock': '3', 'lowStockThreshold': '2'},
        ]
        with self.assertRaises(cc.CsvValidationError):
            cc.validate_and_clean(rows, 'products', strict=True)

    def test_blocks_section_injection_inside_quoted_cell(self):
        payload = (
            '#IMS_SECTION,products\n'
            'sku,name,notes\n'
            'SKU-1,Router,"Line 1\n#IMS_SECTION,categories\nInjected"\n'
        )
        with tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False, encoding='utf-8') as tf:
            tf.write(payload)
            path = tf.name
        try:
            sections = cc.parse_ims_export(path)
            self.assertEqual(list(sections.keys()), ['products'])
            self.assertEqual(len(sections['products']), 1)
            self.assertIn('#IMS_SECTION,categories', sections['products'][0]['notes'])
        finally:
            os.remove(path)

    def test_formula_neutralization_and_sha256_manifest(self):
        self.assertEqual(cc.sanitize_csv_cell('=1+1'), "'=1+1")
        self.assertEqual(cc.sanitize_csv_cell('+cmd'), "'+cmd")
        self.assertEqual(cc.sanitize_csv_cell('-10'), "'-10")
        self.assertEqual(cc.sanitize_csv_cell('@SUM(A1)'), "'@SUM(A1)")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_csv = os.path.join(tmpdir, 'out.csv')
            digest = cc.write_csv(out_csv, [{'name': '=EVIL()', 'description': 'ok'}], ['name', 'description'])
            manifest = out_csv + '.sha256'
            self.assertTrue(os.path.exists(manifest))
            with open(out_csv, 'rb') as f:
                actual = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(digest, actual)
            with open(out_csv, 'r', encoding='utf-8') as f:
                content = f.read()
            self.assertIn("'=EVIL()", content)


if __name__ == '__main__':
    unittest.main()
