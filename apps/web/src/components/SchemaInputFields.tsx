import { useId, type ChangeEvent } from "react";
import type { ToolInputProperty, ToolInputSchema } from "../schema-input";
import { NULL_INPUT_VALUE } from "../schema-input";

function inputType(property: ToolInputProperty): string {
  const types = Array.isArray(property.type) ? property.type : [property.type ?? "string"];
  return types.find((type) => type !== "null") ?? "string";
}

function optionKey(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

function optionLabel(value: unknown): string {
  return typeof value === "string" ? value : optionKey(value);
}

export function SchemaInputFields({
  schema,
  rawValues,
  errors,
  onChange,
  disabled = false,
}: {
  schema: ToolInputSchema;
  rawValues: Record<string, string>;
  errors: Record<string, string>;
  onChange: (name: string, value: string) => void;
  disabled?: boolean;
}) {
  const idPrefix = useId();
  const properties = Object.entries(schema.properties ?? {});
  const required = new Set(schema.required ?? []);

  if (properties.length === 0) return <p className="muted schema-input-empty">This tool takes no arguments.</p>;

  return <div className="form-grid readiness-form schema-inputs">
    {properties.map(([name, property]) => {
      const id = `${idPrefix}-${name}`;
      const hintId = `${id}-hint`;
      const errorId = `${id}-error`;
      const isRequired = required.has(name);
      const raw = rawValues[name] ?? "";
      const error = errors[name];
      const type = inputType(property);
      const nullableByType = Array.isArray(property.type) && property.type.includes("null");
      const nullAllowed = nullableByType && (!property.enum || property.enum.some((value) => value === null));
      const setValue = (value: string) => onChange(name, value);
      const fieldProps = {
        id,
        "aria-required": isRequired,
        "aria-invalid": Boolean(error),
        "aria-describedby": error ? `${hintId} ${errorId}` : hintId,
        disabled,
        value: raw,
        onChange: (event: ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setValue(event.currentTarget.value),
      };
      const isNull = raw === NULL_INPUT_VALUE;

      return <div className="schema-input-field" key={name}>
        <label className="schema-input-label" htmlFor={id}>{property.title ?? name}{isRequired ? <span className="required-mark" aria-hidden="true"> *</span> : null}</label>
        {property.enum ? <select {...fieldProps}>
          <option value="">Select a value…</option>
          {property.enum.map((option) => <option key={optionKey(option)} value={optionKey(option)}>{optionLabel(option)}</option>)}
        </select> : type === "boolean" ? <select {...fieldProps}>
          <option value="">Choose…</option>
          <option value="true">Yes</option>
          <option value="false">No</option>
          {nullAllowed ? <option value={NULL_INPUT_VALUE}>Null</option> : null}
        </select> : <>
          {nullAllowed ? <select
            className="schema-null-choice"
            aria-label={`${property.title ?? name} value`}
            value={isNull ? NULL_INPUT_VALUE : "value"}
            disabled={disabled}
            onChange={(event) => setValue(event.currentTarget.value === NULL_INPUT_VALUE ? NULL_INPUT_VALUE : raw === NULL_INPUT_VALUE ? "" : raw)}
          ><option value="value">Set a value</option><option value={NULL_INPUT_VALUE}>Null</option></select> : null}
          {isNull ? <span className="schema-null-value">Null will be sent for this field.</span> : type === "object" || type === "array" ? <textarea
            {...fieldProps}
            rows={5}
            spellCheck={false}
            placeholder={type === "array" ? "Enter a JSON array" : "Enter a JSON object"}
          /> : <input
            {...fieldProps}
            type={type === "integer" || type === "number" ? "number" : "text"}
            step={type === "integer" ? 1 : type === "number" ? "any" : undefined}
            min={type === "integer" || type === "number" ? property.minimum : undefined}
            max={type === "integer" || type === "number" ? property.maximum : undefined}
            minLength={type === "string" ? property.minLength : undefined}
            maxLength={type === "string" ? property.maxLength : undefined}
            disabled={isNull}
            placeholder={property.description ? "Enter a value" : undefined}
          />}
        </>}
        <small id={hintId}>{property.description ? `${property.description} ` : ""}{isRequired ? "Required." : "Optional."}</small>
        {error ? <small className="schema-field-error" id={errorId} role="alert">{error}</small> : null}
      </div>;
    })}
  </div>;
}
