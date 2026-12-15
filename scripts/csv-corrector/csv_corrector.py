#!/usr/bin/env python3
"""
IMS CSV Corrector (Hardened — Member 02 / R2 Tampering, Policy 5.6 & 5.7)
------------------------------------------------------------------------
Validates and normalizes CSV files against exact Prisma IMS schemas:
  - Synchronized Prisma enums (on_backorder, pre_deployment, post_deployment,
    repair_out, repair_return, defective, found, moved_to_department)
  - Strict column & enum mapping by default (disables loose fuzzy matching)
  - Strict numeric validation (rejects negative/unparseable stock, prices,
    thresholds, and lead times; never fabricates stock=1)
  - Enforces UNIQUE_FIELDS duplicate detection
  - Collision-free IDs (omits hardcoded csv-0001 primary keys so the IMS
    backend allocates atomic server-side IDs)
  - RFC-4180 streaming multi-section parser (prevents #IMS_SECTION injection
    inside quoted multi-line cells)
  - CSV formula neutralization (=, +, -, @, TAB, CR)
  - Generates companion SHA-256 integrity manifest (.sha256) per output file

No external libraries required.
"""

import csv
import hashlib
import io
import os
import random
import string
import sys
from datetime import datetime
from difflib import get_close_matches

# ---------------------------------------------------------------------------
# IMS import schema per section — synchronized with backend/prisma/schema.prisma
# ---------------------------------------------------------------------------

SCHEMAS = {
    'categories': {
        'required': ['name'],
        'optional': ['description'],
        'all':      ['name', 'description'],
    },
    'locations': {
        'required': ['name', 'type'],
        'optional': ['parentId', 'notes'],
        'all':      ['name', 'type', 'parentId', 'notes'],
        'enums': {
            'type': ['branch', 'building', 'floor', 'room', 'rack', 'shelf'],
        },
    },
    'products': {
        'required': ['sku', 'name', 'categoryId', 'unit', 'currentStock', 'lowStockThreshold'],
        'optional': ['description', 'locationId', 'supplier', 'unitPrice',
                     'status', 'expiryDate', 'leadTimeDays', 'notes'],
        'all':      ['sku', 'name', 'description', 'categoryId', 'unit',
                     'currentStock', 'lowStockThreshold', 'locationId',
                     'supplier', 'unitPrice', 'status', 'expiryDate',
                     'leadTimeDays', 'notes'],
        'enums': {
            # Synced with Prisma ProductStatus enum (Policy 5.7)
            'status': ['active', 'discontinued', 'obsolete', 'on_backorder'],
            'unit':   ['pcs', 'dozen', 'box', 'pack', 'g', 'kg', 'mg', 'oz',
                       'lb', 'ton', 'ml', 'liter', 'gallon', 'cup', 'mm', 'cm',
                       'm', 'km', 'inch', 'ft', 'yard', 'cm2', 'm2', 'roll',
                       'sheet', 'can', 'bottle', 'bag', 'carton'],
        },
    },
    'stock-movements': {
        'required': ['productId', 'quantity'],
        'optional': ['movementType', 'reason', 'locationId'],
        'all':      ['productId', 'quantity', 'movementType', 'reason', 'locationId'],
        'enums': {
            # Synced with Prisma MovementType enum (Policy 5.7)
            'movementType': [
                'stock_in', 'stock_out', 'adjustment', 'transfer',
                'moved_to_department', 'borrowed', 'returned', 'lost', 'found',
                'pre_deployment', 'post_deployment', 'repair_out', 'repair_return',
                'damaged', 'defective', 'disposal', 'opening_stock',
            ],
        },
    },
    'stock-details': {
        'required': ['productId'],
        'optional': ['assetTag', 'barcode', 'modelNumber', 'serialNumber', 'macId',
                     'dateStock', 'brand', 'itemType', 'condition', 'warrantyExpiry',
                     'warrantyNotes', 'currentStatus', 'currentLocationId',
                     'custodian', 'lastCheckedDate', 'checkedBy', 'notes'],
        'all':      ['productId', 'assetTag', 'barcode', 'modelNumber', 'serialNumber',
                     'macId', 'dateStock', 'brand', 'itemType', 'condition',
                     'warrantyExpiry', 'warrantyNotes', 'currentStatus',
                     'currentLocationId', 'custodian', 'lastCheckedDate', 'checkedBy', 'notes'],
        'enums': {
            'condition':     ['new', 'good', 'fair', 'poor'],
            # Synced with Prisma ItemStatus enum (Policy 5.7)
            'currentStatus': ['active', 'damaged', 'sold', 'lost', 'returned',
                              'deployed', 'borrowed', 'disposed', 'repair', 'defective'],
        },
    },
    'floor-plans': {
        'required': ['name', 'width', 'height', 'planJson'],
        'optional': ['locationId', 'description'],
        'all':      ['name', 'width', 'height', 'planJson', 'locationId', 'description'],
    },
}

ALIASES = {
    # --- categories ---
    'category name': 'name', 'category_name': 'name', 'cat name': 'name',
    'category description': 'description', 'desc': 'description',

    # --- locations ---
    'location name': 'name', 'location_name': 'name', 'loc name': 'name',
    'location type': 'type', 'location_type': 'type', 'loc type': 'type',
    'parent': 'parentId', 'parent id': 'parentId', 'parent_id': 'parentId',
    'parent location': 'parentId', 'parentlocation': 'parentId',
    'remark': 'notes', 'remarks': 'notes', 'location notes': 'notes',

    # --- products ---
    'product sku': 'sku', 'product_sku': 'sku', 'item sku': 'sku',
    'product code': 'sku', 'product_code': 'sku', 'item code': 'sku', 'code': 'sku',
    'product name': 'name', 'product_name': 'name', 'item name': 'name',
    'item': 'name', 'product': 'name',
    'product description': 'description', 'item description': 'description',
    'category id': 'categoryId', 'category_id': 'categoryId', 'cat id': 'categoryId',
    'category': 'categoryId',
    'unit of measure': 'unit', 'unit_of_measure': 'unit', 'uom': 'unit', 'measure': 'unit',
    'stock': 'currentStock', 'current stock': 'currentStock', 'current_stock': 'currentStock',
    'opening stock': 'currentStock', 'count': 'currentStock',
    'quantity': 'currentStock', 'qty': 'currentStock',
    'stock qty': 'currentStock', 'stock quantity': 'currentStock',
    'low stock': 'lowStockThreshold', 'low_stock': 'lowStockThreshold',
    'low stock threshold': 'lowStockThreshold', 'low_stock_threshold': 'lowStockThreshold',
    'minimum stock': 'lowStockThreshold', 'min stock': 'lowStockThreshold',
    'reorder point': 'lowStockThreshold', 'reorder level': 'lowStockThreshold',
    'location id': 'locationId', 'location_id': 'locationId', 'loc id': 'locationId',
    'location': 'locationId', 'current location': 'locationId',
    'linked location': 'locationId',
    'vendor': 'supplier', 'vendor name': 'supplier', 'supplier name': 'supplier',
    'supplier / vendor': 'supplier', 'brand': 'supplier',
    'price': 'unitPrice', 'unit price': 'unitPrice', 'unit_price': 'unitPrice',
    'unit cost': 'unitPrice', 'cost': 'unitPrice', 'cost price': 'unitPrice',
    'product status': 'status', 'item status': 'status', 'stock status': 'status',
    'expiry': 'expiryDate', 'expiry date': 'expiryDate', 'expiry_date': 'expiryDate',
    'expiration': 'expiryDate', 'expiration date': 'expiryDate',
    'license expiration': 'expiryDate', 'license end date': 'expiryDate',
    'lead time': 'leadTimeDays', 'lead_time': 'leadTimeDays',
    'lead time days': 'leadTimeDays', 'lead_time_days': 'leadTimeDays',
    'product notes': 'notes', 'item notes': 'notes',

    # --- stock-movements ---
    'product id': 'productId', 'product_id': 'productId', 'item id': 'productId',
    'movement type': 'movementType', 'movement_type': 'movementType',
    'movement qty': 'quantity', 'movement quantity': 'quantity',
    'movement reason': 'reason', 'note': 'reason',
    'movement no': 'reason', 'recorded date': 'reason',
    'from location': 'locationId', 'to location': 'locationId',

    # --- stock-details ---
    'serial number': 'serialNumber', 'serial_number': 'serialNumber', 'serial': 'serialNumber',
    'model number': 'modelNumber', 'model_number': 'modelNumber', 'model': 'modelNumber',
    'mac id': 'macId', 'mac_id': 'macId', 'mac address': 'macId', 'mac': 'macId',
    'asset tag': 'assetTag', 'asset_tag': 'assetTag', 'asset id': 'assetTag',
    'inventory id': 'assetTag',
    'stock id': 'stockId',
    'condition': 'condition',
    'date received': 'dateStock', 'purchase date': 'dateStock', 'date added': 'dateStock',
    'warranty expiry': 'warrantyExpiry', 'warranty_expiry': 'warrantyExpiry',
    'warranty expiration': 'warrantyExpiry',
    'warranty notes': 'warrantyNotes', 'warranty_notes': 'warrantyNotes',
    'item condition': 'condition',
    'current location id': 'currentLocationId', 'current_location_id': 'currentLocationId',
    'assigned to': 'custodian',
    'device type': 'itemType', 'kind': 'itemType', 'item type': 'itemType',
    'last maintenance date': 'lastCheckedDate', 'last checked date': 'lastCheckedDate',
    'next maintenance date': 'notes', 'maintenance notes': 'notes',
    'checked by': 'checkedBy',

    # --- floor-plans ---
    'floor plan name': 'name', 'plan name': 'name',
    'floor plan width': 'width', 'plan width': 'width',
    'floor plan height': 'height', 'plan height': 'height',
    'plan json': 'planJson', 'plan data': 'planJson',
    'floor plan data': 'planJson',
    'floor plan status': 'notes', 'dimensions': 'notes',
    'objects count': 'notes', 'score': 'notes', 'linked product': 'notes',
}

SIGNALS = {
    'categories':      {'name', 'description', 'category name', 'category_name'},
    'locations':       {'type', 'parentid', 'parent id', 'location type', 'location_type'},
    'products':        {'sku', 'currentstock', 'current stock', 'lowstockthreshold',
                        'low stock threshold', 'categoryid', 'category id', 'unitprice'},
    'stock-movements': {'productid', 'product id', 'movementtype', 'movement type',
                        'movement_type'},
    'stock-details':   {'serialnumber', 'serial number', 'assettag', 'asset tag',
                        'stockid', 'stock id', 'macid', 'mac id'},
    'floor-plans':     {'planjson', 'plan json', 'plandata', 'plan data', 'width', 'height'},
}

UNIQUE_FIELDS = {
    'categories':      ['name'],
    'locations':       ['name'],
    'products':        ['sku'],
    'stock-movements': [],
    'stock-details':   ['serialNumber', 'assetTag'],
    'floor-plans':     ['name'],
}

FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


class CsvValidationError(ValueError):
    """Raised when input CSV rows violate strict integrity or schema rules."""


# ---------------------------------------------------------------------------
# Security & integrity helpers (Policy 5.6 & 5.7)
# ---------------------------------------------------------------------------

def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection leaders on string cells."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in FORMULA_PREFIXES:
        return "'" + value
    return value


def sanitize_row(row: dict) -> dict:
    return {k: sanitize_csv_cell(str(v) if v is not None else '') for k, v in row.items()}


def write_sha256_manifest(csv_path: str) -> str:
    """Write companion <csv_path>.sha256 integrity manifest and return hex digest."""
    h = hashlib.sha256()
    with open(csv_path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    digest = h.hexdigest()
    manifest_path = f"{csv_path}.sha256"
    with open(manifest_path, 'w', encoding='utf-8') as mf:
        mf.write(f"{digest}  {os.path.basename(csv_path)}\n")
    return digest


def parse_non_negative_int(raw: str, field_name: str, row_num: int, max_val: int = 100_000) -> int:
    text = (raw or '').strip()
    if not text:
        raise CsvValidationError(f"Row {row_num}: '{field_name}' is required and must be a non-negative integer")
    try:
        num = float(text)
    except ValueError:
        raise CsvValidationError(f"Row {row_num}: invalid integer '{raw}' for '{field_name}'")
    if not num.is_integer() or int(num) < 0 or int(num) > max_val:
        raise CsvValidationError(f"Row {row_num}: '{field_name}' must be an integer between 0 and {max_val} (got '{raw}')")
    return int(num)


def parse_optional_non_negative_float(raw: str, field_name: str, row_num: int, max_val: float = 100_000_000.0) -> str:
    text = (raw or '').strip().replace(',', '')
    if not text:
        return ''
    try:
        num = float(text)
    except ValueError:
        raise CsvValidationError(f"Row {row_num}: invalid numeric value '{raw}' for '{field_name}'")
    if num < 0 or num > max_val:
        raise CsvValidationError(f"Row {row_num}: '{field_name}' must be between 0 and {max_val} (got '{raw}')")
    return str(num)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def rand_id(n=5):
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=n))


def norm(h: str) -> str:
    return h.strip().lower().replace('_', ' ').replace('-', ' ')


def map_column(header: str, all_fields: list, allow_fuzzy: bool = False):
    """Map column header using exact/alias matches; fuzzy matching disabled by default (Policy 5.7)."""
    h = norm(header)
    candidate = ALIASES.get(h)
    if candidate and candidate in all_fields:
        return candidate
    for f in all_fields:
        if h == f.lower():
            return f
    if allow_fuzzy:
        lower_fields = [f.lower() for f in all_fields]
        hits = get_close_matches(h, lower_fields, n=1, cutoff=0.85)
        if hits:
            return all_fields[lower_fields.index(hits[0])]
    return None


def detect_section(headers: list) -> str:
    normed = {norm(h) for h in headers}
    scores = {sec: len(normed & sigs) for sec, sigs in SIGNALS.items()}
    best = max(scores, key=scores.get)
    if scores[best] > 0:
        return best
    best_sec, best_cov = 'products', 0
    for sec, schema in SCHEMAS.items():
        cov = sum(1 for h in headers if map_column(h, schema['all']) is not None)
        if cov > best_cov:
            best_cov, best_sec = cov, sec
    return best_sec


def normalize_enum(value: str, valid: list, field_name: str = 'enum', row_num: int = 0) -> str:
    """Strictly normalize enum value against Prisma enum list; reject invalid values (Policy 5.7)."""
    v = value.lower().strip().replace(' ', '_').replace('-', '_')
    for val in valid:
        if v == val.lower().replace('-', '_'):
            return val
    raise CsvValidationError(
        f"Row {row_num}: invalid value '{value}' for '{field_name}'. Allowed: {', '.join(valid)}"
    )


def correct_rows(rows: list, section: str, strict: bool = True) -> tuple:
    schema = SCHEMAS[section]
    all_fields = schema['all']
    enums = schema.get('enums', {})

    if not rows:
        return [], {'mapped': {}, 'unmapped': [], 'missing_required': schema['required'], 'rows': 0, 'errors': []}

    input_headers = list(rows[0].keys())
    mapping = {}
    unmapped = []

    for h in input_headers:
        std = map_column(h, all_fields, allow_fuzzy=not strict)
        if std and std not in mapping.values():
            mapping[h] = std
        else:
            unmapped.append(h)

    missing_required = [r for r in schema['required'] if r not in mapping.values()]
    errors = []
    corrected = []

    for idx, row in enumerate(rows, start=1):
        new_row = {f: '' for f in all_fields}
        for src, dst in mapping.items():
            val = (row.get(src) or '').strip()
            if dst in enums and val:
                try:
                    val = normalize_enum(val, enums[dst], dst, idx)
                except CsvValidationError as exc:
                    errors.append(str(exc))
                    continue
            new_row[dst] = val

        # Strict numeric validation for products and stock-movements
        if section == 'products':
            if new_row.get('currentStock', '') != '':
                try:
                    new_row['currentStock'] = str(parse_non_negative_int(new_row['currentStock'], 'currentStock', idx))
                except CsvValidationError as exc:
                    errors.append(str(exc))
            if new_row.get('lowStockThreshold', '') != '':
                try:
                    new_row['lowStockThreshold'] = str(parse_non_negative_int(new_row['lowStockThreshold'], 'lowStockThreshold', idx))
                except CsvValidationError as exc:
                    errors.append(str(exc))
            if new_row.get('unitPrice', '') != '':
                try:
                    new_row['unitPrice'] = parse_optional_non_negative_float(new_row['unitPrice'], 'unitPrice', idx)
                except CsvValidationError as exc:
                    errors.append(str(exc))
            if new_row.get('leadTimeDays', '') != '':
                try:
                    new_row['leadTimeDays'] = str(parse_non_negative_int(new_row['leadTimeDays'], 'leadTimeDays', idx, 3650))
                except CsvValidationError as exc:
                    errors.append(str(exc))
        elif section == 'stock-movements':
            if new_row.get('quantity', '') != '':
                try:
                    qty = int(float(new_row['quantity']))
                    mtype = new_row.get('movementType', 'stock_in') or 'stock_in'
                    if mtype != 'adjustment' and qty <= 0:
                        raise CsvValidationError(f"Row {idx}: quantity must be positive for '{mtype}' (got '{new_row['quantity']}')")
                    if qty == 0 or abs(qty) > 10_000:
                        raise CsvValidationError(f"Row {idx}: quantity out of allowed bounds (got '{new_row['quantity']}')")
                    new_row['quantity'] = str(qty)
                except ValueError:
                    errors.append(f"Row {idx}: invalid integer quantity '{new_row['quantity']}'")
                except CsvValidationError as exc:
                    errors.append(str(exc))

        corrected.append(new_row)

    if strict and errors:
        raise CsvValidationError('; '.join(errors))

    report = {
        'mapped':           mapping,
        'unmapped':         unmapped,
        'missing_required': missing_required,
        'rows':             len(corrected),
        'errors':           errors,
    }
    return corrected, report


def validate_and_clean(rows: list, section: str, strict: bool = True) -> tuple:
    """
    Validate cleaned rows:
    - Skip completely blank rows
    - Enforce UNIQUE_FIELDS duplicate detection (Policy 5.7)
    - Sanitize formula-injection prefixes on all string cells (Policy 5.6)
    """
    schema = SCHEMAS[section]
    required = schema['required']
    all_fields = schema['all']

    valid, skipped = [], 0
    for row in rows:
        if all(not (row.get(f) or '').strip() for f in required):
            skipped += 1
        else:
            valid.append(row)
    if skipped:
        print(f"  SKIPPED : {skipped} row(s) — all required fields empty")

    # Enforce UNIQUE_FIELDS duplicate detection (previously unimplemented)
    duplicates = []
    for ufield in UNIQUE_FIELDS.get(section, []):
        seen = {}
        for idx, r in enumerate(valid, start=1):
            val = (r.get(ufield) or '').strip().lower()
            if not val:
                continue
            if val in seen:
                duplicates.append(f"Duplicate {ufield} '{r[ufield]}' at rows {seen[val]} and {idx}")
            else:
                seen[val] = idx

    if duplicates:
        if strict:
            raise CsvValidationError('; '.join(duplicates))
        for msg in duplicates:
            print(f"  WARNING : {msg}")

    for field in required:
        n_empty = sum(1 for r in valid if not (r.get(field) or '').strip())
        if n_empty:
            print(f"  WARNING : '{field}' empty in {n_empty}/{len(valid)} row(s) — fill manually")

    has_data = {f for f in all_fields if any((r.get(f) or '').strip() for r in valid)}
    keep = [f for f in all_fields if f in required or f in has_data]
    cleaned = [sanitize_row({f: r.get(f, '') for f in keep}) for r in valid]
    return cleaned, keep


def write_csv(path: str, rows: list, fieldnames: list) -> str:
    safe_rows = [sanitize_row(r) for r in rows]
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(safe_rows)
    return write_sha256_manifest(path)


def slug(value: str, fallback: str) -> str:
    cleaned = ''.join(ch.lower() if ch.isalnum() else '-' for ch in value.strip())
    cleaned = '-'.join(part for part in cleaned.split('-') if part)
    return cleaned[:48] or fallback


def is_inventory_list(headers: list) -> bool:
    normed = {norm(h) for h in headers}
    has_description = 'description' in normed or 'item name' in normed or 'product name' in normed
    per_unit_signals = {'model number', 'serial number', 'mac id', 'mac address',
                        'asset tag', 'asset id', 'barcode', 'inventory id',
                        'count', 'device type', 'condition'}
    matched = per_unit_signals & normed
    return has_description and len(matched) >= 2


def write_unified_csv(path: str, sections: dict) -> str:
    with open(path, 'w', newline='', encoding='utf-8') as f:
        for section, payload in sections.items():
            f.write(f"#IMS_SECTION,{section}\n")
            writer = csv.DictWriter(f, fieldnames=payload['fieldnames'])
            writer.writeheader()
            writer.writerows([sanitize_row(r) for r in payload['rows']])
            f.write("\n")
    return write_sha256_manifest(path)


def _pick(row: dict, *keys: str) -> str:
    for k in keys:
        v = (row.get(k) or '').strip()
        if v:
            return v
    return ''


def infer_location_type(name: str) -> str:
    n = name.lower()
    if any(k in n for k in ('branch', 'site', 'campus')):
        return 'branch'
    if any(k in n for k in ('building', 'bldg', 'tower', 'block')):
        return 'building'
    if any(k in n for k in ('floor', 'level', 'storey', 'story')):
        return 'floor'
    if any(k in n for k in ('rack', 'server rack', 'network rack')):
        return 'rack'
    if any(k in n for k in ('shelf', 'cabinet', 'drawer', 'locker')):
        return 'shelf'
    return 'room'


def convert_inventory_list(rows: list) -> dict:
    """
    Hardened inventory list converter (Policy 5.7):
    - Rejects negative/unparseable Count, Low Stock Threshold, Unit Price, Lead Time
      instead of silently defaulting stock=1.
    - Omits colliding hardcoded primary key IDs (csv-0001) so the backend allocates
      collision-free IDs atomically.
    - Uses Prisma-aligned status enum ('on_backorder').
    """
    now = datetime.now().isoformat(timespec='milliseconds') + 'Z'
    dept_id = ''
    locations = {}
    categories = {}
    products = []
    errors = []

    NOTES_FIELDS = [
        ('Model Number', 'Model'), ('Serial Number', 'Serial'),
        ('MAC ID', 'MAC'), ('MAC Address', 'MAC'),
        ('Asset Tag', 'Asset Tag'), ('Barcode', 'Barcode'),
        ('Inventory ID', 'Inventory ID'), ('Stock ID', 'Stock ID'),
        ('Condition', 'Condition'), ('Custodian', 'Custodian'),
        ('Assigned To', 'Assigned To'), ('Device Type', 'Device Type'),
        ('Kind', 'Kind'), ('Item Type', 'Item Type'),
        ('IMEI 1', 'IMEI 1'), ('IMEI 2', 'IMEI 2'),
        ('Warranty Notes', 'Warranty Notes'),
        ('Color', 'Color'), ('Size', 'Size'), ('Material', 'Material'),
        ('Processor', 'Processor'), ('RAM', 'RAM'), ('Storage', 'Storage'),
        ('Operating System', 'OS'), ('Software Version', 'SW Version'),
        ('License Key', 'License Key'), ('License Type', 'License Type'),
        ('License Seats', 'License Seats'),
        ('License Start Date', 'License Start'), ('License End Date', 'License End'),
        ('License Expiration', 'License Exp'),
        ('Account Name', 'Account'), ('Account Number', 'Acct No'),
        ('Telephone Number', 'Phone'), ('Plan', 'Plan'), ('Speed', 'Speed'),
        ('Address', 'Address'), ('Place', 'Place'),
        ('Purchase Order Number', 'PO No'), ('Invoice Number', 'Invoice No'),
        ('Last Maintenance Date', 'Last Maint'), ('Next Maintenance Date', 'Next Maint'),
        ('Maintenance Notes', 'Maint Notes'),
        ('Remarks', 'Remarks'), ('Note', 'Note'),
        ('Total Cost', 'Total Cost'), ('Total Value', 'Total Value'),
        ('Currency', 'Currency'), ('Date Received', 'Date Received'),
        ('Purchase Date', 'Purchase Date'), ('Date Added', 'Date Added'),
    ]

    status_map = {
        'active': 'active', 'discontinued': 'discontinued',
        'obsolete': 'obsolete', 'on-backorder': 'on_backorder',
        'on_backorder': 'on_backorder', 'on backorder': 'on_backorder',
        'backorder': 'on_backorder',
    }

    for idx, row in enumerate(rows, start=1):
        description = _pick(row, 'Description', 'Item Name', 'Product Name', 'Name', 'Product')
        if not description:
            continue

        raw_location = _pick(row, 'Location', 'Current Location', 'Location Name', 'Place', 'Room', 'Area')
        location_name = raw_location or 'Unassigned'
        loc_key = slug(location_name, f'location-{idx}')
        if loc_key not in locations:
            locations[loc_key] = {
                'name': location_name,
                'type': infer_location_type(location_name),
                'parentId': '',
                'departmentId': dept_id,
                'notes': '',
                'createdAt': now,
                'updatedAt': now,
            }

        raw_cat = _pick(row, 'Category', 'Category Name', 'Kind')
        cat_name = raw_cat or 'Imported Items'
        cat_key = slug(cat_name, 'imported-items')
        if cat_key not in categories:
            categories[cat_key] = {
                'name': cat_name,
                'description': 'Imported from CSV',
                'departmentId': dept_id,
                'createdAt': now,
                'updatedAt': now,
            }

        # Strict numeric validation — never silently default invalid numbers to stock=1
        count_raw = _pick(row, 'Count', 'Quantity', 'Opening Stock', 'Current Stock', 'Stock')
        try:
            stock = parse_non_negative_int(count_raw, 'Count', idx) if count_raw else 0
        except CsvValidationError as exc:
            errors.append(str(exc))
            continue

        lst_raw = _pick(row, 'Low Stock Threshold')
        try:
            lst = parse_non_negative_int(lst_raw, 'Low Stock Threshold', idx) if lst_raw else 10
        except CsvValidationError as exc:
            errors.append(str(exc))
            continue

        price_raw = _pick(row, 'Unit Cost', 'Unit Price', 'Cost')
        try:
            price_val = parse_optional_non_negative_float(price_raw, 'Unit Price', idx)
        except CsvValidationError as exc:
            errors.append(str(exc))
            continue

        lt_raw = _pick(row, 'Lead Time Days', 'Lead Time')
        try:
            lt_val = str(parse_non_negative_int(lt_raw, 'Lead Time Days', idx, 3650)) if lt_raw else ''
        except CsvValidationError as exc:
            errors.append(str(exc))
            continue

        raw_status = _pick(row, 'Status', 'Stock Status').lower().strip()
        if raw_status and raw_status not in status_map:
            errors.append(f"Row {idx}: invalid product status '{raw_status}'")
            continue
        status_val = status_map.get(raw_status, 'active')

        unit_val = _pick(row, 'Unit') or 'pcs'
        supplier_val = _pick(row, 'Supplier', 'Vendor', 'Supplier / Vendor', 'Brand')
        expiry_val = _pick(row, 'Warranty Expiry', 'License Expiration', 'Expiry Date', 'License End Date')

        note_parts = []
        seen_values = set()
        for col, label in NOTES_FIELDS:
            v = (row.get(col) or '').strip()
            if v and v not in seen_values:
                note_parts.append(f"{label}: {v}")
                seen_values.add(v)
        extra_note = _pick(row, 'Note', 'Remarks', 'Notes')
        if extra_note and extra_note not in seen_values:
            note_parts.append(extra_note)

        # Collision-free: omit hardcoded csv-0001 'id' so backend assigns atomic IDs
        products.append(sanitize_row({
            'sku': _pick(row, 'SKU', 'Product Code', 'Item Code'),
            'name': description[:80],
            'description': description,
            'category': cat_name,
            'departmentId': dept_id,
            'unit': unit_val,
            'currentStock': str(stock),
            'lowStockThreshold': str(lst),
            'location': location_name,
            'supplier': supplier_val,
            'unitPrice': price_val,
            'status': status_val,
            'expiryDate': expiry_val,
            'leadTimeDays': lt_val,
            'notes': '; '.join(note_parts),
            'createdAt': now,
            'updatedAt': now,
        }))

    if errors:
        raise CsvValidationError('; '.join(errors))

    return {
        'categories': {
            'fieldnames': ['name', 'description', 'departmentId', 'createdAt', 'updatedAt'],
            'rows': [sanitize_row(c) for c in categories.values()],
        },
        'locations': {
            'fieldnames': ['name', 'type', 'parentId', 'departmentId', 'notes', 'createdAt', 'updatedAt'],
            'rows': [sanitize_row(l) for l in locations.values()],
        },
        'products': {
            'fieldnames': [
                'sku', 'name', 'description', 'category', 'departmentId', 'unit',
                'currentStock', 'lowStockThreshold', 'location', 'supplier',
                'unitPrice', 'status', 'expiryDate', 'leadTimeDays', 'notes',
                'createdAt', 'updatedAt',
            ],
            'rows': products,
        },
    }


def print_report(section: str, report: dict, out_name: str, digest: str = ''):
    status = 'OK' if not report['missing_required'] else 'INCOMPLETE'
    print(f"\n  [{status}] {section}")
    print(f"  Rows    : {report['rows']}")
    if report['mapped']:
        print(f"  Mapped  : {len(report['mapped'])} column(s)")
        for src, dst in report['mapped'].items():
            arrow = '  ' if norm(src) == dst.lower() else '->'
            print(f"            {src!r:30s} {arrow} {dst!r}")
    if report['unmapped']:
        print(f"  Skipped : {report['unmapped']}")
    if report['missing_required']:
        print(f"  MISSING : {report['missing_required']}  <- fill these manually")
    print(f"  Output  : {out_name}")
    if digest:
        print(f"  SHA-256 : {digest}")


# ---------------------------------------------------------------------------
# RFC-4180 streaming multi-section IMS export parser (Policy 5.7)
# ---------------------------------------------------------------------------

def parse_ims_export(filepath: str) -> dict:
    """
    Parse a multi-section IMS export file using RFC-4180 csv.reader so embedded
    newlines inside quoted cells cannot inject fake '#IMS_SECTION,' directives.
    """
    sections = {}
    current_section = None
    current_headers = None
    current_rows = []

    with open(filepath, newline='', encoding='utf-8-sig') as f:
        reader = csv.reader(f)
        for values in reader:
            if not values or not any(v.strip() for v in values):
                continue
            if values[0].strip() == '#IMS_SECTION' and len(values) >= 2:
                if current_section is not None and current_headers is not None:
                    sections[current_section] = current_rows
                current_section = values[1].strip()
                current_headers = None
                current_rows = []
                continue
            if current_section and current_headers is None:
                current_headers = [v.strip() for v in values]
            elif current_section and current_headers:
                row = dict(zip(current_headers, [v.strip() for v in values]))
                current_rows.append(row)

    if current_section is not None and current_headers is not None:
        sections[current_section] = current_rows

    return sections


def load_format_columns(path: str) -> dict:
    result = {}
    current_section = None
    with open(path, newline='', encoding='utf-8-sig') as f:
        for values in csv.reader(f):
            if not values or not any(v.strip() for v in values):
                continue
            if values[0].strip() == '#IMS_SECTION' and len(values) >= 2:
                current_section = values[1].strip()
                continue
            if current_section and current_section not in result:
                result[current_section] = [c.strip() for c in values]
    return result


def apply_format(format_path: str):
    if not os.path.exists(format_path):
        return
    fmt = load_format_columns(format_path)
    for section, cols in fmt.items():
        if section in SCHEMAS and cols:
            SCHEMAS[section]['all'] = cols
    loaded = ', '.join(f"{s}({len(c)})" for s, c in fmt.items() if s in SCHEMAS)
    print(f"  format.csv loaded  ->  {loaded}")


def process_file(input_path: str):
    filename = os.path.basename(input_path)
    out_dir = os.path.dirname(input_path)
    date_str = datetime.now().strftime('%Y%m%d-%H%M%S')

    print(f"\n{'-'*55}")
    print(f"  File : {filename}")

    with open(input_path, encoding='utf-8-sig') as f:
        first_line = f.readline().strip()

    if first_line.startswith('#IMS_SECTION'):
        sections = parse_ims_export(input_path)
        if not sections:
            print("  No recognizable sections found.")
            return
        print(f"  Format: IMS export  ({', '.join(sections.keys())})")
        for sec_name, rows in sections.items():
            if sec_name not in SCHEMAS:
                print(f"  Skip  : unknown section '{sec_name}'")
                continue
            corrected, report = correct_rows(rows, sec_name, strict=True)
            uid = rand_id(5)
            out_name = f"corrected-{uid}-{date_str}.csv"
            out_path = os.path.join(out_dir, out_name)
            cleaned, fieldnames = validate_and_clean(corrected, sec_name, strict=True)
            digest = write_csv(out_path, cleaned, fieldnames)
            print_report(sec_name, report, out_name, digest)
    else:
        with open(input_path, newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            headers = list(reader.fieldnames or [])
            rows = list(reader)

        if is_inventory_list(headers):
            uid = rand_id(5)
            out_name = f"corrected-{uid}-{date_str}.csv"
            out_path = os.path.join(out_dir, out_name)
            sections = convert_inventory_list(rows)
            digest = write_unified_csv(out_path, sections)
            print("  Format: Inventory list")
            print(f"  Rows   : {len(sections['products']['rows'])} product(s)")
            print(f"  Output : {out_name}")
            print(f"  SHA-256: {digest}")
            return

        section = detect_section(headers)
        print("  Format: Plain CSV")
        corrected, report = correct_rows(rows, section, strict=True)
        uid = rand_id(5)
        out_name = f"corrected-{uid}-{date_str}.csv"
        out_path = os.path.join(out_dir, out_name)
        cleaned, fieldnames = validate_and_clean(corrected, section, strict=True)
        digest = write_csv(out_path, cleaned, fieldnames)
        print_report(section, report, out_name, digest)


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    apply_format(os.path.join(script_dir, 'format.csv'))

    if len(sys.argv) > 1:
        target = sys.argv[1]
        if not os.path.isabs(target):
            target = os.path.join(script_dir, target)
        if not os.path.exists(target):
            print(f"File not found: {target}")
            sys.exit(1)
        try:
            process_file(target)
        except CsvValidationError as exc:
            print(f"  VALIDATION FAILED: {exc}")
            sys.exit(2)
        return

    csv_files = sorted(
        f for f in os.listdir(script_dir)
        if f.lower().endswith('.csv')
        and not f.startswith('corrected-')
        and f != 'format.csv'
    )

    if not csv_files:
        print("No CSV files found in this directory.")
        sys.exit(0)

    print(f"Found {len(csv_files)} file(s) to process.")
    for fname in csv_files:
        try:
            process_file(os.path.join(script_dir, fname))
        except CsvValidationError as exc:
            print(f"  VALIDATION FAILED ({fname}): {exc}")
            sys.exit(2)

    print(f"\n{'-'*55}")
    print("Done.")


if __name__ == '__main__':
    main()
