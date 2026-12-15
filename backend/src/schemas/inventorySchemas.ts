import { SchemaValidator, rejectUnknownKeys } from '../middleware/validate';

export const VALID_MOVEMENT_TYPES = [
  'stock_in', 'stock_out', 'adjustment', 'borrowed', 'returned', 'lost', 'found',
  'transfer', 'moved_to_department', 'pre_deployment', 'post_deployment',
  'repair_out', 'repair_return', 'damaged', 'defective', 'disposal', 'opening_stock',
] as const;

export const VALID_PRODUCT_STATUSES = [
  'active', 'discontinued', 'obsolete', 'on_backorder',
] as const;

export const MAX_MOVEMENT_QTY = 10_000;
export const MAX_STOCK_QTY = 100_000;
export const MAX_UNIT_PRICE = 100_000_000;
export const MAX_BULK_ITEMS = 500;

const PRODUCT_CREATE_KEYS = new Set([
  'sku', 'name', 'description', 'categoryId', 'locationId', 'unit',
  'currentStock', 'lowStockThreshold', 'supplier', 'unitPrice',
  'status', 'expiryDate', 'leadTimeDays', 'notes',
]);

// Policy 5.1: PUT /api/products/:id strictly forbids currentStock, departmentId, pendingApproval, archivedAt
const PRODUCT_UPDATE_KEYS = new Set([
  'sku', 'name', 'description', 'categoryId', 'locationId', 'unit',
  'lowStockThreshold', 'supplier', 'unitPrice', 'status',
  'expiryDate', 'leadTimeDays', 'notes',
]);

const MOVEMENT_CREATE_KEYS = new Set([
  'movementType', 'remarks', 'items', 'toDepartmentId',
  'deploymentSiteName', 'deploymentAddress', 'deploymentLatitude',
  'deploymentLongitude', 'deployedToName', 'deploymentNotes',
]);

const MOVEMENT_ITEM_KEYS = new Set([
  'stockDetailId', 'productId', 'quantity', 'fromLocationId', 'toLocationId', 'reason',
]);

const MOVEMENT_UPDATE_KEYS = new Set(['status', 'remarks']);
const MOVEMENT_REVERSE_KEYS = new Set(['reason']);
const BULK_CREATE_KEYS = new Set(['products']);
const BULK_ROW_KEYS = new Set([
  'sku', 'name', 'description', 'categoryId', 'locationId', 'unit',
  'quantity', 'lowStockThreshold', 'supplier', 'unitPrice', 'notes',
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function parseBoundedInt(val: unknown, field: string, min: number, max: number): { value?: number; error?: string } {
  const num = typeof val === 'string' && val.trim() !== '' ? Number(val) : typeof val === 'number' ? val : NaN;
  if (!Number.isInteger(num)) return { error: `${field} must be an integer` };
  if (num < min || num > max) return { error: `${field} must be between ${min} and ${max}` };
  return { value: num };
}

function parseOptionalNumber(val: unknown, field: string, min: number, max: number): { value?: number | null; error?: string } {
  if (val === undefined || val === null || val === '') return { value: null };
  const num = Number(val);
  if (!Number.isFinite(num)) return { error: `${field} must be a valid number` };
  if (num < min || num > max) return { error: `${field} must be between ${min} and ${max}` };
  return { value: num };
}

function validateProductFields(body: Record<string, unknown>, isCreate: boolean): string | null {
  if (isCreate && (typeof body.name !== 'string' || !body.name.trim())) {
    return 'name is required';
  }
  if (body.name !== undefined && (typeof body.name !== 'string' || !body.name.trim() || body.name.length > 200)) {
    return 'name must be a non-empty string under 200 characters';
  }
  if (body.sku !== undefined && body.sku !== null && body.sku !== '' && (typeof body.sku !== 'string' || body.sku.length > 80)) {
    return 'sku must be a string under 80 characters';
  }
  if (typeof body.categoryId !== 'string' || !body.categoryId.trim()) {
    return 'categoryId is required';
  }
  if (body.locationId !== undefined && body.locationId !== null && typeof body.locationId !== 'string') {
    return 'locationId must be a string or null';
  }
  if (isCreate && body.currentStock !== undefined && body.currentStock !== '') {
    const stock = parseBoundedInt(body.currentStock, 'currentStock', 0, MAX_STOCK_QTY);
    if (stock.error) return stock.error;
  }
  if (body.lowStockThreshold !== undefined && body.lowStockThreshold !== '') {
    const threshold = parseBoundedInt(body.lowStockThreshold, 'lowStockThreshold', 0, MAX_STOCK_QTY);
    if (threshold.error) return threshold.error;
  }
  const price = parseOptionalNumber(body.unitPrice, 'unitPrice', 0, MAX_UNIT_PRICE);
  if (price.error) return price.error;

  if (body.leadTimeDays !== undefined && body.leadTimeDays !== null && body.leadTimeDays !== '') {
    const lt = parseBoundedInt(body.leadTimeDays, 'leadTimeDays', 0, 3650);
    if (lt.error) return lt.error;
  }
  if (body.status !== undefined && body.status !== '' && !VALID_PRODUCT_STATUSES.includes(body.status as any)) {
    return `status must be one of: ${VALID_PRODUCT_STATUSES.join(', ')}`;
  }
  if (body.expiryDate !== undefined && body.expiryDate !== null && body.expiryDate !== '') {
    const parsedDate = new Date(String(body.expiryDate));
    if (Number.isNaN(parsedDate.getTime())) return 'expiryDate must be a valid ISO date';
  }
  if (body.description !== undefined && body.description !== null && (typeof body.description !== 'string' || body.description.length > 2000)) {
    return 'description must be a string under 2000 characters';
  }
  if (body.notes !== undefined && body.notes !== null && (typeof body.notes !== 'string' || body.notes.length > 2000)) {
    return 'notes must be a string under 2000 characters';
  }
  return null;
}

export const createProductSchema: SchemaValidator = (input) => {
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, PRODUCT_CREATE_KEYS, 'product creation');
  if (unknown) return { ok: false, error: unknown };
  const err = validateProductFields(input, true);
  return err ? { ok: false, error: err } : { ok: true, data: input };
};

export const updateProductSchema: SchemaValidator = (input) => {
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, PRODUCT_UPDATE_KEYS, 'product update');
  if (unknown) return { ok: false, error: unknown };
  const err = validateProductFields(input, false);
  return err ? { ok: false, error: err } : { ok: true, data: input };
};

export const bulkProductsSchema: SchemaValidator = (input) => {
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, BULK_CREATE_KEYS, 'bulk product creation');
  if (unknown) return { ok: false, error: unknown };
  if (!Array.isArray(input.products) || input.products.length === 0) {
    return { ok: false, error: 'products must be a non-empty array' };
  }
  if (input.products.length > MAX_BULK_ITEMS) {
    return { ok: false, error: `Maximum ${MAX_BULK_ITEMS} products allowed per bulk request` };
  }
  for (let i = 0; i < input.products.length; i++) {
    const row = input.products[i];
    if (!isPlainObject(row)) return { ok: false, error: `Row ${i + 1} must be an object` };
    const rowUnknown = rejectUnknownKeys(row, BULK_ROW_KEYS, `bulk product row ${i + 1}`);
    if (rowUnknown) return { ok: false, error: rowUnknown };
    if (typeof row.name !== 'string' || !row.name.trim() || row.name.length > 200) {
      return { ok: false, error: `Row ${i + 1}: name must be a non-empty string under 200 characters` };
    }
    if (typeof row.categoryId !== 'string' || !row.categoryId.trim()) {
      return { ok: false, error: `Row ${i + 1}: categoryId is required` };
    }
    if (row.quantity !== undefined && row.quantity !== '') {
      const q = parseBoundedInt(row.quantity, `Row ${i + 1} quantity`, 0, MAX_STOCK_QTY);
      if (q.error) return { ok: false, error: q.error };
    }
    if (row.lowStockThreshold !== undefined && row.lowStockThreshold !== '') {
      const t = parseBoundedInt(row.lowStockThreshold, `Row ${i + 1} lowStockThreshold`, 0, MAX_STOCK_QTY);
      if (t.error) return { ok: false, error: t.error };
    }
    const p = parseOptionalNumber(row.unitPrice, `Row ${i + 1} unitPrice`, 0, MAX_UNIT_PRICE);
    if (p.error) return { ok: false, error: p.error };
  }
  return { ok: true, data: input };
};

export const createStockMovementSchema: SchemaValidator = (input) => {
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, MOVEMENT_CREATE_KEYS, 'stock movement');
  if (unknown) return { ok: false, error: unknown };

  const { movementType, items, toDepartmentId, deploymentLatitude, deploymentLongitude, remarks } = input;
  if (typeof movementType !== 'string' || !VALID_MOVEMENT_TYPES.includes(movementType as any)) {
    return { ok: false, error: `movementType must be one of: ${VALID_MOVEMENT_TYPES.join(', ')}` };
  }
  if (!Array.isArray(items) || items.length === 0) {
    return { ok: false, error: 'movementType and non-empty items array are required' };
  }
  if (items.length > MAX_BULK_ITEMS) {
    return { ok: false, error: `Maximum ${MAX_BULK_ITEMS} line items allowed per movement` };
  }
  if (remarks !== undefined && remarks !== null && (typeof remarks !== 'string' || remarks.length > 1000)) {
    return { ok: false, error: 'remarks must be a string under 1000 characters' };
  }
  if (movementType === 'moved_to_department' && (typeof toDepartmentId !== 'string' || !toDepartmentId.trim())) {
    return { ok: false, error: 'toDepartmentId is required for moved_to_department' };
  }
  if (movementType === 'pre_deployment') {
    const lat = parseOptionalNumber(deploymentLatitude, 'deploymentLatitude', -90, 90);
    if (lat.error) return { ok: false, error: lat.error };
    const lon = parseOptionalNumber(deploymentLongitude, 'deploymentLongitude', -180, 180);
    if (lon.error) return { ok: false, error: lon.error };
  }

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (!isPlainObject(item)) return { ok: false, error: `Item ${i + 1} must be an object` };
    const itemUnknown = rejectUnknownKeys(item, MOVEMENT_ITEM_KEYS, `movement item ${i + 1}`);
    if (itemUnknown) return { ok: false, error: itemUnknown };

    if (!item.productId && !item.stockDetailId) {
      return { ok: false, error: `Item ${i + 1} must include productId or stockDetailId` };
    }
    if (item.productId !== undefined && (typeof item.productId !== 'string' || !item.productId.trim())) {
      return { ok: false, error: `Item ${i + 1}: productId must be a non-empty string` };
    }
    if (item.stockDetailId !== undefined && item.stockDetailId !== null && (typeof item.stockDetailId !== 'string' || !item.stockDetailId.trim())) {
      return { ok: false, error: `Item ${i + 1}: stockDetailId must be a non-empty string` };
    }

    // Policy 5.1: Enforce strictly positive integer quantities for all non-adjustment movements
    // (blocks negative quantity sign-flip bug with stockDetailId on stock_out/deducting types)
    const rawQty = item.quantity === undefined ? 1 : item.quantity;
    if (movementType === 'adjustment') {
      const parsed = parseBoundedInt(rawQty, `Item ${i + 1} quantity`, -MAX_MOVEMENT_QTY, MAX_MOVEMENT_QTY);
      if (parsed.error) return { ok: false, error: parsed.error };
      if (parsed.value === 0) return { ok: false, error: `Item ${i + 1} quantity cannot be zero` };
    } else {
      const parsed = parseBoundedInt(rawQty, `Item ${i + 1} quantity`, 1, MAX_MOVEMENT_QTY);
      if (parsed.error) return { ok: false, error: parsed.error };
      if (item.stockDetailId && parsed.value !== 1) {
        return { ok: false, error: `Item ${i + 1}: quantity must be 1 when targeting a specific stockDetailId` };
      }
    }

    if (movementType === 'moved_to_department' && (typeof item.toLocationId !== 'string' || !item.toLocationId.trim())) {
      return { ok: false, error: 'New location is required for moved_to_department' };
    }
  }

  return { ok: true, data: input };
};

export const updateStockMovementSchema: SchemaValidator = (input) => {
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, MOVEMENT_UPDATE_KEYS, 'stock movement update');
  if (unknown) return { ok: false, error: unknown };
  // Policy 5.3: Forbid direct cancellation via PUT; cancellations must use DELETE /:id for stock rollback
  if (input.status !== undefined && input.status !== 'pending' && input.status !== 'committed') {
    return {
      ok: false,
      error: 'Invalid status transition. Only pending -> committed is allowed via PUT; use DELETE /:id to cancel with stock rollback.',
    };
  }
  if (input.remarks !== undefined && input.remarks !== null && (typeof input.remarks !== 'string' || input.remarks.length > 1000)) {
    return { ok: false, error: 'remarks must be a string under 1000 characters' };
  }
  return { ok: true, data: input };
};

export const reverseStockMovementSchema: SchemaValidator = (input) => {
  if (input === undefined || input === null) return { ok: true, data: {} };
  if (!isPlainObject(input)) return { ok: false, error: 'Request body must be a JSON object' };
  const unknown = rejectUnknownKeys(input, MOVEMENT_REVERSE_KEYS, 'stock movement reversal');
  if (unknown) return { ok: false, error: unknown };
  if (input.reason !== undefined && input.reason !== null && (typeof input.reason !== 'string' || input.reason.length > 500)) {
    return { ok: false, error: 'reason must be a string under 500 characters' };
  }
  return { ok: true, data: input };
};
