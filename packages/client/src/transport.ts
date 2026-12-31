export interface ClientOptions {
  endpoint: string;
  instanceId: string;
  credential: (body: string) => Promise<string>;
  /**
   * Optional single renewal after HTTP 401. Receives the refused token and
   * returns its replacement. Returning the same token ends the call.
   */
  renew?: (rejected: string) => Promise<string>;
  transport: (request: Request) => Promise<Response>;
}

export interface CallOptions {
  /**
   * Runs once, after a credential is available and before the first dispatch.
   * Record a durable reservation here. A throw cancels the call unchanged.
   */
  admit?: () => Promise<void>;
  signal?: AbortSignal;
}

export class BridgeClientError extends Error {
  readonly code: string;
  readonly requestId: string;
  readonly status?: number;
  constructor(code: string, requestId: string, status?: number) {
    super(code);
    this.code = code;
    this.requestId = requestId;
    if (status !== undefined) this.status = status;
  }
}
