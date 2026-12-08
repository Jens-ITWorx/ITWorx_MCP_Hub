export const workspaceName = "ITWorx MCP Hub" as const;

export function bootstrapMessage(): string {
  return `${workspaceName} web workspace is ready for WP-120.`;
}
