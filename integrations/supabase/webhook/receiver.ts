/**
 * Standard Webhooks receiver for Evolution Go deliveries.
 *
 * This module is the application-layer receiver. It authenticates a delivery
 * (HMAC-SHA256 over the raw bytes, timestamp window, signed instance binding)
 * and hands it to a consumer callback exactly once per webhook id. It does not
 * terminate TLS: whoever terminates TLS (ingress, proxy, Supabase edge) is
 * responsible for protecting the connection, including the negotiated TLS
 * version and hybrid post-quantum key agreement. The receiver cannot observe
 * the handshake; it only sees the HTTP request after termination.
 *
 * The callback MUST implement deduplication atomically together with its side
 * effect (for example, insert the effect and the webhook id in the same
 * database transaction). Marking an id before applying the effect can lose a
 * delivery; this module never keeps its own deduplication state, so a retry
 * after a timeout still reaches the callback.
 */

const SECRET_PREFIX = "whsec_";
const SIGNATURE_VERSION = "v1";

export const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;
export const DEFAULT_TOLERANCE_SECONDS = 5 * 60;
/** Raw bytes backed by a plain ArrayBuffer, as WebCrypto and fetch require. */
export type WebhookBody = Uint8Array<ArrayBuffer>;

export type WebhookOutcome = "processed" | "duplicate";

export interface EvolutionWebhookDelivery {
  /** Opaque `webhook-id`, stable across retries of the same event. */
  readonly id: string;
  /** Instance that produced the event, taken from the signed JSON body. */
  readonly instanceId: string;
  /** Event name from the signed JSON body. */
  readonly event: string;
  /** Raw request bytes, exactly the bytes covered by the signature. */
  readonly body: WebhookBody;
  /** Parsed JSON object; only the top-level shape is validated here. */
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface EvolutionWebhookConfig {
  /** Instances allowed to deliver to this endpoint. */
  readonly instanceIds: readonly string[];
  /** One or two `whsec_` secrets; two during rotation overlap. */
  readonly secrets: readonly string[];
  /**
   * Consumer callback. It must persist the effect and the delivery id in one
   * atomic unit and return `duplicate` when the id was already committed.
   * Throw only for retryable failures: they are answered with 503.
   */
  readonly processOnce: (
    delivery: EvolutionWebhookDelivery,
  ) => Promise<WebhookOutcome>;
  /** Maximum accepted request body. Defaults to 10 MiB, matching the sender. */
  readonly maxBodyBytes?: number;
  /** Allowed clock skew in seconds. Defaults to 5 minutes. */
  readonly toleranceSeconds?: number;
  /** Clock in milliseconds, injectable for tests. */
  readonly now?: () => number;
}

class BodyTooLargeError extends Error {}
class InvalidPayloadError extends Error {}

function decodeBase64(value: string): WebhookBody {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function parseSecret(secret: string): WebhookBody {
  if (!secret.startsWith(SECRET_PREFIX)) {
    throw new TypeError("webhook secret must start with whsec_");
  }
  let bytes: WebhookBody;
  try {
    bytes = decodeBase64(secret.slice(SECRET_PREFIX.length));
  } catch {
    throw new TypeError("webhook secret is not valid base64");
  }
  if (bytes.byteLength !== 32) {
    throw new TypeError("webhook secret must decode to exactly 32 bytes");
  }
  return bytes;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function parseTimestamp(value: string): number | null {
  if (!/^\d{1,12}$/.test(value)) return null;
  const timestamp = Number(value);
  return Number.isSafeInteger(timestamp) ? timestamp : null;
}


function signingContent(
  id: string,
  timestamp: string,
  body: Uint8Array,
): WebhookBody {
  const prefix = new TextEncoder().encode(`${id}.${timestamp}.`);
  const signed = new Uint8Array(prefix.byteLength + body.byteLength);
  signed.set(prefix, 0);
  signed.set(body, prefix.byteLength);
  return signed;
}

function parsePayload(body: Uint8Array): Record<string, unknown> {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new InvalidPayloadError();
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new InvalidPayloadError();
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new InvalidPayloadError();
  }
  return value as Record<string, unknown>;
}

async function readBodyLimited(
  request: Request,
  maxBodyBytes: number,
): Promise<WebhookBody> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBodyBytes) {
      throw new BodyTooLargeError();
    }
  }
  if (request.body === null) return new Uint8Array(0);

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBodyBytes) {
        await reader.cancel().catch(() => {});
        throw new BodyTooLargeError();
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // The reader may already be closed after cancel().
    }
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

function parseSignatures(header: string): WebhookBody[] {
  const signatures: WebhookBody[] = [];
  for (const entry of header.split(/\s+/)) {
    if (entry.length === 0) continue;
    const comma = entry.indexOf(",");
    if (comma <= 0) continue;
    if (entry.slice(0, comma) !== SIGNATURE_VERSION) continue;
    try {
      signatures.push(decodeBase64(entry.slice(comma + 1)));
    } catch {
      // Ignore malformed entries; another valid one may still match.
    }
  }
  return signatures;
}

function jsonResponse(
  status: number,
  payload: Readonly<Record<string, unknown>>,
  headers: Readonly<Record<string, string>> = {},
): Response {
  const responseHeaders = new Headers(headers);
  responseHeaders.set("content-type", "application/json; charset=utf-8");
  responseHeaders.set("cache-control", "no-store");
  return new Response(JSON.stringify(payload), {
    status,
    headers: responseHeaders,
  });
}

/**
 * Builds a fetch-style handler for Evolution Go webhook deliveries.
 *
 * Responses: 200 processed/duplicate, 400 malformed headers/body/JSON,
 * 401 bad signature or stale timestamp, 403 instance outside the allowlist,
 * 405 wrong method, 413 body too large, 503 retryable consumer failure.
 */
export function createEvolutionWebhookHandler(
  config: EvolutionWebhookConfig,
): (request: Request) => Promise<Response> {
  if (config.instanceIds.length === 0) {
    throw new TypeError("instanceIds must contain at least one instance");
  }
  const instances = new Set<string>();
  for (const instanceId of config.instanceIds) {
    if (!isNonEmptyString(instanceId)) {
      throw new TypeError("instanceIds must be non-empty strings");
    }
    instances.add(instanceId);
  }
  if (config.secrets.length < 1 || config.secrets.length > 2) {
    throw new TypeError("secrets must contain one or two secrets");
  }
  const secretBytes = config.secrets.map(parseSecret);
  if (typeof config.processOnce !== "function") {
    throw new TypeError("processOnce is required");
  }
  const maxBodyBytes = config.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes <= 0) {
    throw new TypeError("maxBodyBytes must be a positive integer");
  }
  const toleranceSeconds = config.toleranceSeconds ??
    DEFAULT_TOLERANCE_SECONDS;
  if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) {
    throw new TypeError("toleranceSeconds must be a non-negative number");
  }
  const now = config.now ?? (() => Date.now());
  const processOnce = config.processOnce;

  let keysPromise: Promise<CryptoKey[]> | null = null;
  const keys = (): Promise<CryptoKey[]> => {
    keysPromise ??= Promise.all(
      secretBytes.map((secret) =>
        crypto.subtle.importKey(
          "raw",
          secret,
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["verify"],
        )
      ),
    );
    return keysPromise;
  };

  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") {
      return jsonResponse(405, { error: "method_not_allowed" }, {
        allow: "POST",
      });
    }

    const id = request.headers.get("webhook-id");
    const timestampHeader = request.headers.get("webhook-timestamp");
    const signatureHeader = request.headers.get("webhook-signature");
    if (
      id === null || timestampHeader === null || signatureHeader === null
    ) {
      return jsonResponse(400, { error: "missing_webhook_headers" });
    }
    if (
      id.length === 0 || id.length > 255 || !/^[\x21-\x7e]+$/.test(id)
    ) {
      return jsonResponse(400, { error: "invalid_webhook_id" });
    }
    const timestamp = parseTimestamp(timestampHeader);
    if (timestamp === null) {
      return jsonResponse(400, { error: "invalid_timestamp" });
    }
    const currentSeconds = Math.floor(now() / 1000);
    if (Math.abs(currentSeconds - timestamp) > toleranceSeconds) {
      return jsonResponse(401, { error: "timestamp_out_of_tolerance" });
    }

    let body: WebhookBody;
    try {
      body = await readBodyLimited(request, maxBodyBytes);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return jsonResponse(413, { error: "body_too_large" });
      }
      return jsonResponse(400, { error: "unreadable_body" });
    }

    const signed = signingContent(id, timestampHeader, body);
    const signatures = parseSignatures(signatureHeader);
    if (signatures.length === 0) {
      return jsonResponse(401, { error: "invalid_signature" });
    }
    let authenticated = false;
    for (const key of await keys()) {
      for (const signature of signatures) {
        if (await crypto.subtle.verify("HMAC", key, signature, signed)) {
          authenticated = true;
          break;
        }
      }
      if (authenticated) break;
    }
    if (!authenticated) {
      return jsonResponse(401, { error: "invalid_signature" });
    }

    let payload: Record<string, unknown>;
    try {
      payload = parsePayload(body);
    } catch {
      return jsonResponse(400, { error: "invalid_payload" });
    }
    const instanceId = payload.instanceId;
    const event = payload.event;
    if (!isNonEmptyString(instanceId) || !isNonEmptyString(event)) {
      return jsonResponse(400, { error: "invalid_payload" });
    }
    if (!instances.has(instanceId)) {
      return jsonResponse(403, { error: "instance_not_allowed" });
    }

    const delivery: EvolutionWebhookDelivery = Object.freeze({
      id,
      instanceId,
      event,
      body,
      payload,
    });

    let outcome: WebhookOutcome;
    try {
      outcome = await processOnce(delivery);
    } catch {
      return jsonResponse(503, { error: "temporary_failure" }, {
        "retry-after": "30",
      });
    }
    if (outcome !== "processed" && outcome !== "duplicate") {
      return jsonResponse(503, { error: "temporary_failure" }, {
        "retry-after": "30",
      });
    }
    return jsonResponse(200, { status: outcome });
  };
}
