import { z } from 'zod';

/**
 * Policy 5.1: Strict server-side Zod schemas (.strict()) for every write route in
 * products.ts (including /bulk & /import/csv), stockMovements.ts, and importRequests.ts.
 */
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

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

function coerceOptionalInt(min: number, max: number, label: string) {
  return z.preprocess(
    (val) => (val === '' || val === null ? undefined : val),
    z.coerce
      .number({ invalid_type_error: `${label} must be a valid number` })
      .int(`${label} must be an integer`)
      .min(min, `${label} must be between ${min} and ${max}`)
      .max(max, `${label} must be between ${min} and ${max}`)
      .optional(),
  );
}

function coerceOptionalNumber(min: number, max: number, label: string) {
  return z.preprocess(
    (val) => (val === '' || val === null ? undefined : val),
    z.coerce
      .number({ invalid_type_error: `${label} must be a valid number` })
      .finite(`${label} must be a finite number`)
      .min(min, `${label} must be between ${min} and ${max}`)
      .max(max, `${label} must be between ${min} and ${max}`)
      .optional(),
  );
}

const optionalNullableString = (maxLen: number, label: string) =>
  z.string({ invalid_type_error: `${label} must be a string` })
    .max(maxLen, `${label} must be under ${maxLen} characters`)
    .nullable()
    .optional();

const optionalDateString = z.preprocess(
  (val) => (val === '' ? null : val),
  z.string()
    .refine(v => !Number.isNaN(Date.parse(v)), { message: 'expiryDate must be a valid ISO date' })
    .nullable()
    .optional(),
);

// POST /api/products
export const createProductSchema = z.object({
  sku: optionalNullableString(80, 'sku'),
  name: z.string({ required_error: 'name is required', invalid_type_error: 'name must be a string' })
    .trim()
    .min(1, 'name is required')
    .max(200, 'name must be under 200 characters'),
  description: optionalNullableString(2000, 'description'),
  categoryId: z.string({ required_error: 'categoryId is required', invalid_type_error: 'categoryId is required' })
    .trim()
    .min(1, 'categoryId is required'),
  locationId: optionalNullableString(100, 'locationId'),
  unit: z.string().trim().min(1).max(30).optional(),
  currentStock: coerceOptionalInt(0, MAX_STOCK_QTY, 'currentStock'),
  lowStockThreshold: coerceOptionalInt(0, MAX_STOCK_QTY, 'lowStockThreshold'),
  supplier: optionalNullableString(200, 'supplier'),
  unitPrice: coerceOptionalNumber(0, MAX_UNIT_PRICE, 'unitPrice'),
  status: z.enum(VALID_PRODUCT_STATUSES).optional(),
  expiryDate: optionalDateString,
  leadTimeDays: coerceOptionalInt(0, 3650, 'leadTimeDays'),
  notes: optionalNullableString(2000, 'notes'),
}).strict();

// PUT /api/products/:id — strictly forbids currentStock, departmentId, pendingApproval, archivedAt
export const updateProductSchema = z.object({
  sku: optionalNullableString(80, 'sku'),
  name: z.string({ invalid_type_error: 'name must be a string' })
    .trim()
    .min(1, 'name cannot be empty')
    .max(200, 'name must be under 200 characters')
    .optional(),
  description: optionalNullableString(2000, 'description'),
  categoryId: z.string({ required_error: 'categoryId is required', invalid_type_error: 'categoryId is required' })
    .trim()
    .min(1, 'categoryId is required'),
  locationId: optionalNullableString(100, 'locationId'),
  unit: z.string().trim().min(1).max(30).optional(),
  lowStockThreshold: coerceOptionalInt(0, MAX_STOCK_QTY, 'lowStockThreshold'),
  supplier: optionalNullableString(200, 'supplier'),
  unitPrice: coerceOptionalNumber(0, MAX_UNIT_PRICE, 'unitPrice'),
  status: z.enum(VALID_PRODUCT_STATUSES).optional(),
  expiryDate: optionalDateString,
  leadTimeDays: coerceOptionalInt(0, 3650, 'leadTimeDays'),
  notes: optionalNullableString(2000, 'notes'),
}).strict();

// POST /api/products/bulk
const bulkProductRowSchema = z.object({
  sku: optionalNullableString(80, 'sku'),
  name: z.string({ required_error: 'name is required' }).trim().min(1, 'name is required').max(200),
  description: optionalNullableString(2000, 'description'),
  categoryId: z.string({ required_error: 'categoryId is required' }).trim().min(1, 'categoryId is required'),
  locationId: optionalNullableString(100, 'locationId'),
  unit: z.string().trim().min(1).max(30).optional(),
  quantity: coerceOptionalInt(0, MAX_STOCK_QTY, 'quantity'),
  lowStockThreshold: coerceOptionalInt(0, MAX_STOCK_QTY, 'lowStockThreshold'),
  supplier: optionalNullableString(200, 'supplier'),
  unitPrice: coerceOptionalNumber(0, MAX_UNIT_PRICE, 'unitPrice'),
  notes: optionalNullableString(2000, 'notes'),
}).strict();

export const bulkProductsSchema = z.object({
  products: z.array(bulkProductRowSchema)
    .min(1, 'products must be a non-empty array')
    .max(MAX_BULK_ITEMS, `Maximum ${MAX_BULK_ITEMS} products allowed per bulk request`),
}).strict();

// POST /api/products/import/csv & POST /api/stock-movements/import/csv (Policy 5.1 & 5.7)
export const csvImportSchema = z.object({
  csv: z.string({ required_error: 'CSV data required' }).trim().min(1, 'CSV data required'),
  fileName: optionalNullableString(255, 'fileName'),
  manifestSha256: z.preprocess(
    (val) => (val === '' || val === null ? undefined : val),
    z.string()
      .trim()
      .regex(SHA256_HEX_RE, 'manifestSha256 must be a valid 64-character SHA-256 hex digest')
      .optional(),
  ),
}).strict();

// POST /api/stock-movements
const movementItemSchema = z.object({
  stockDetailId: z.string().trim().min(1).nullable().optional(),
  productId: z.string().trim().min(1).optional(),
  quantity: z.preprocess(
    (val) => (val === undefined || val === '' ? 1 : val),
    z.coerce.number({ invalid_type_error: 'quantity must be an integer' }).int('quantity must be an integer'),
  ),
  fromLocationId: optionalNullableString(100, 'fromLocationId'),
  toLocationId: optionalNullableString(100, 'toLocationId'),
  reason: optionalNullableString(500, 'reason'),
}).strict();

export const createStockMovementSchema = z.object({
  movementType: z.enum(VALID_MOVEMENT_TYPES),
  remarks: optionalNullableString(1000, 'remarks'),
  items: z.array(movementItemSchema)
    .min(1, 'movementType and non-empty items array are required')
    .max(MAX_BULK_ITEMS, `Maximum ${MAX_BULK_ITEMS} line items allowed per movement`),
  toDepartmentId: optionalNullableString(100, 'toDepartmentId'),
  deploymentSiteName: optionalNullableString(200, 'deploymentSiteName'),
  deploymentAddress: optionalNullableString(500, 'deploymentAddress'),
  deploymentLatitude: coerceOptionalNumber(-90, 90, 'deploymentLatitude'),
  deploymentLongitude: coerceOptionalNumber(-180, 180, 'deploymentLongitude'),
  deployedToName: optionalNullableString(200, 'deployedToName'),
  deploymentNotes: optionalNullableString(1000, 'deploymentNotes'),
}).strict().superRefine((data, ctx) => {
  if (data.movementType === 'moved_to_department' && !data.toDepartmentId?.trim()) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['toDepartmentId'],
      message: 'toDepartmentId is required for moved_to_department',
    });
  }

  data.items.forEach((item, idx) => {
    if (!item.productId && !item.stockDetailId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['items', idx],
        message: 'Each item must include productId or stockDetailId',
      });
    }

    // Policy 5.1: Enforce strictly positive integers for all non-adjustment movements
    // (blocks stock_out negative-quantity sign-flip attack even when stockDetailId is set)
    if (data.movementType === 'adjustment') {
      if (item.quantity === 0 || Math.abs(item.quantity) > MAX_MOVEMENT_QTY) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['items', idx, 'quantity'],
          message: `quantity must be a non-zero integer between -${MAX_MOVEMENT_QTY} and ${MAX_MOVEMENT_QTY}`,
        });
      }
    } else {
      if (item.quantity < 1 || item.quantity > MAX_MOVEMENT_QTY) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['items', idx, 'quantity'],
          message: `quantity must be an integer between 1 and ${MAX_MOVEMENT_QTY}`,
        });
      }
      if (item.stockDetailId && item.quantity !== 1) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['items', idx, 'quantity'],
          message: 'quantity must be 1 when targeting a specific stockDetailId',
        });
      }
    }

    if (data.movementType === 'moved_to_department' && !item.toLocationId?.trim()) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['items', idx, 'toLocationId'],
        message: 'New location is required for moved_to_department',
      });
    }
  });
});

// PUT /api/stock-movements/:id — Policy 5.3: forbids status='cancelled' (use DELETE /:id)
export const updateStockMovementSchema = z.object({
  status: z.enum(['pending', 'committed'], {
    errorMap: () => ({
      message: 'Invalid status transition. Only pending -> committed is allowed via PUT; use DELETE /:id to cancel with stock rollback.',
    }),
  }).optional(),
  remarks: optionalNullableString(1000, 'remarks'),
}).strict();

// POST /api/stock-movements/:id/reverse
export const reverseStockMovementSchema = z.object({
  reason: optionalNullableString(500, 'reason'),
}).strict();

// DELETE /api/stock-movements/:id
export const cancelStockMovementSchema = z.object({
  reason: optionalNullableString(500, 'reason'),
}).strict();

// PATCH /api/import-requests/:id/approve & /reject (Policy 5.1)
export const approveImportRequestSchema = z.object({}).strict();

export const rejectImportRequestSchema = z.object({
  reason: optionalNullableString(500, 'reason'),
}).strict();
