import { Parser } from 'json2csv';
import { parse } from 'csv-parse/sync';

// Policy 5.6: Neutralize spreadsheet formula injection characters (=, +, -, @, TAB, CR)
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function sanitizeCsvCell(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  if (FORMULA_PREFIX_RE.test(value)) {
    return `'${value}`;
  }
  return value;
}

export function sanitizeRowForCsv<T>(row: T): T {
  if (row === null || row === undefined) return row;
  if (typeof row !== 'object' || row instanceof Date) return sanitizeCsvCell(row) as T;
  const cleaned: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(row as Record<string, unknown>)) {
    if (Array.isArray(val)) {
      cleaned[key] = val.map(item => sanitizeRowForCsv(item));
    } else if (val && typeof val === 'object' && !(val instanceof Date)) {
      cleaned[key] = sanitizeRowForCsv(val);
    } else {
      cleaned[key] = sanitizeCsvCell(val);
    }
  }
  return cleaned as T;
}

export function csvToJson<T>(csvContent: string): T[] {
  try {
    return parse(csvContent, {
      columns: (headers: string[]) => headers.map(header => header.replace(/^\uFEFF/, '').trim()),
      skip_empty_lines: true,
      trim: true,
    }) as T[];
  } catch (error) {
    throw new Error(`CSV parsing error: ${error}`);
  }
}

export function jsonToCsv<T>(data: T[], _filename?: string): string {
  try {
    const safeRows = data.map(row => sanitizeRowForCsv(row));
    const parser = new Parser();
    return parser.parse(safeRows);
  } catch (error) {
    throw new Error(`CSV generation error: ${error}`);
  }
}

export function generateCsvFile<T>(data: T[], _filename: string): Buffer {
  const csv = jsonToCsv(data);
  return Buffer.from(csv, 'utf-8');
}
