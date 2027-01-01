export type BridgeErrorDetails = Readonly<Record<string, unknown>>;
export class BridgeError extends Error {
  declare code: string;
  declare status: number;
  declare details: BridgeErrorDetails | undefined;
  // Set only on the events callback verification error (JSON-RPC mapping).
  declare rpcCode?: number;
  declare reason?: string;
  // details: optional fixed ID fields for conflicts that redirect the caller.
  constructor(code: string, status: number, details: BridgeErrorDetails | undefined = undefined) { super(code); this.code = code; this.status = status; this.details = details; }
}
