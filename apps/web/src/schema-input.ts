import type { ToolDefinition } from "./contracts";

export type ToolInputProperty = NonNullable<ToolDefinition["inputSchema"]["properties"]>[string];
export type ToolInputSchema = ToolDefinition["inputSchema"];

export interface ParsedSchemaArguments {
  arguments: Record<string, unknown>;
  errors: Record<string, string>;
  valid: boolean;
}

export const NULL_INPUT_VALUE = "__schema_null__";

function allowedTypes(property: ToolInputProperty): string[] {
  const types = Array.isArray(property.type) ? property.type : [property.type ?? "string"];
  return types.filter((type) => type !== "null");
}

function supportsNull(property: ToolInputProperty): boolean {
  return Array.isArray(property.type) && property.type.includes("null");
}

function optionValue(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw;
  }
}

function matchesEnum(value: unknown, values: unknown[] | undefined): boolean {
  if (!values) return true;
  return values.some((option) => {
    if (Object.is(option, value)) return true;
    try {
      return JSON.stringify(option) === JSON.stringify(value);
    } catch {
      return false;
    }
  });
}

function boundsError(value: number | string, property: ToolInputProperty): string | null {
  if (typeof value === "number") {
    if (property.minimum !== undefined && value < property.minimum) return `Enter a number no less than ${property.minimum}.`;
    if (property.maximum !== undefined && value > property.maximum) return `Enter a number no greater than ${property.maximum}.`;
  }
  if (typeof value === "string") {
    if (property.minLength !== undefined && value.length < property.minLength) return `Enter at least ${property.minLength} characters.`;
    if (property.maxLength !== undefined && value.length > property.maxLength) return `Use no more than ${property.maxLength} characters.`;
  }
  return null;
}

function parseForType(raw: string, type: string, property: ToolInputProperty): { value?: unknown; error?: string } {
  if (type === "integer" || type === "number") {
    const numeric = Number(raw);
    if (!Number.isFinite(numeric)) return { error: "Enter a valid number." };
    if (type === "integer" && !Number.isSafeInteger(numeric)) return { error: "Enter a whole number." };
    return { value: numeric, error: boundsError(numeric, property) ?? undefined };
  }
  if (type === "boolean") {
    if (raw === "true") return { value: true };
    if (raw === "false") return { value: false };
    return { error: "Choose yes or no." };
  }
  if (type === "array" || type === "object") {
    let value: unknown;
    try {
      value = JSON.parse(raw) as unknown;
    } catch {
      return { error: type === "array" ? "Enter valid JSON for this array." : "Enter valid JSON for this object." };
    }
    if (type === "array" && !Array.isArray(value)) return { error: "Enter a JSON array." };
    if (type === "object" && (typeof value !== "object" || value === null || Array.isArray(value))) return { error: "Enter a JSON object." };
    return { value };
  }
  if (type === "string") return { value: raw, error: boundsError(raw, property) ?? undefined };
  return { error: "This tool input type cannot be entered here." };
}

function parseField(raw: string, property: ToolInputProperty): { value?: unknown; error?: string } {
  if (raw === "") return {};
  if (raw === NULL_INPUT_VALUE) return supportsNull(property) ? { value: null } : { error: "This field does not accept null." };
  if (property.enum) {
    const value = optionValue(raw);
    return matchesEnum(value, property.enum)
      ? { value }
      : { error: "Choose a value listed by this tool's schema." };
  }

  const types = allowedTypes(property);
  if (types.length === 0) return { error: "This field does not accept a value." };
  // Prefer the most specific scalar/structured representation for unions;
  // a plain string remains the fallback when another declared type rejects it.
  const orderedTypes = [...types].sort((left, right) => {
    const priority = (type: string) => ({ integer: 0, number: 1, boolean: 2, object: 3, array: 4, string: 5 }[type as "integer"] ?? 6);
    return priority(left) - priority(right);
  });
  let firstError: string | undefined;
  for (const type of orderedTypes) {
    const parsed = parseForType(raw, type, property);
    if (!parsed.error) return parsed;
    firstError ??= parsed.error;
  }
  return { error: firstError ?? "This tool input is invalid." };
}

function displayValue(value: unknown, property: ToolInputProperty): string {
  if (value === null) return supportsNull(property) ? NULL_INPUT_VALUE : "";
  if (property.enum || typeof value === "object") {
    try {
      return JSON.stringify(value) ?? "";
    } catch {
      return "";
    }
  }
  return String(value);
}

export function defaultSchemaInputValues(schema: ToolInputSchema): Record<string, string> {
  const raw: Record<string, string> = {};
  for (const [name, property] of Object.entries(schema.properties ?? {})) {
    if (property.default !== undefined) raw[name] = displayValue(property.default, property);
  }
  return raw;
}

export function parseSchemaArguments(rawValues: Record<string, string>, schema: ToolInputSchema): ParsedSchemaArguments {
  const args: Record<string, unknown> = {};
  const errors: Record<string, string> = {};
  const properties = schema.properties ?? {};
  const required = new Set(schema.required ?? []);

  for (const name of required) {
    if (!properties[name] || rawValues[name] === undefined || rawValues[name] === "") errors[name] = "This field is required.";
  }

  for (const [name, property] of Object.entries(properties)) {
    const raw = rawValues[name] ?? "";
    if (raw === "") continue;
    const parsed = parseField(raw, property);
    if (parsed.error) errors[name] = parsed.error;
    else if (parsed.value !== undefined) args[name] = parsed.value;
  }

  return { arguments: args, errors, valid: Object.keys(errors).length === 0 };
}
