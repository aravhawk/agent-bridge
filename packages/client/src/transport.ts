export interface ClientOptions {
  endpoint: string;
  instanceId: string;
  credential: (body: string) => Promise<string>;
  transport: (request: Request) => Promise<Response>;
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
