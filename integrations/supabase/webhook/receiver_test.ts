import {
  createEvolutionWebhookHandler,
  type EvolutionWebhookConfig,
  type EvolutionWebhookDelivery,
  type WebhookBody,
  type WebhookOutcome,
} from "./receiver.ts";

const INSTANCE_ID = "instance-alpha";
const NOW_MS = 1_800_000_000_000;
const NOW_SECONDS = Math.floor(NOW_MS / 1000);

const encoder = new TextEncoder();

function assert(condition: unknown, message = "assertion failed"): asserts condition {
  if (!condition) throw new Error(message);
}

function assertEquals<T>(actual: T, expected: T, message?: string): void {
  if (!Object.is(actual, expected)) {
    throw new Error(message ?? `expected ${String(expected)}, got ${String(actual)}`);
  }
}

function secretFromBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `whsec_${btoa(binary)}`;
}

function bytesOf(length: number, seed = 0): WebhookBody {
  return Uint8Array.from({ length }, (_, index) => (index + seed) % 256);
}

const CURRENT_SECRET_BYTES = bytesOf(32, 1);
const PREVIOUS_SECRET_BYTES = bytesOf(32, 101);
const CURRENT_SECRET = secretFromBytes(CURRENT_SECRET_BYTES);
const PREVIOUS_SECRET = secretFromBytes(PREVIOUS_SECRET_BYTES);

function payloadBytes(
  instanceId = INSTANCE_ID,
  event = "messages.upsert",
): WebhookBody {
  return encoder.encode(JSON.stringify({
    instanceId,
    event,
    data: { key: { remoteJid: "5511999999999@s.whatsapp.net" } },
  }));
}

async function signature(
  secret: string,
  id: string,
  timestamp: string,
  body: Uint8Array,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(
      atob(secret.slice("whsec_".length)),
      (char) => char.charCodeAt(0),
    ),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const prefix = encoder.encode(`${id}.${timestamp}.`);
  const signed = new Uint8Array(prefix.length + body.length);
  signed.set(prefix, 0);
  signed.set(body, prefix.length);
  const digest = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, signed),
  );
  let binary = "";
  for (const byte of digest) binary += String.fromCharCode(byte);
  return `v1,${btoa(binary)}`;
}

interface RequestOptions {
  id?: string;
  timestamp?: string;
  body?: WebhookBody;
  secret?: string;
  signatureHeader?: string;
  method?: string;
}

async function makeRequest(options: RequestOptions = {}): Promise<Request> {
  const id = options.id ?? "evt-0001";
  const timestamp = options.timestamp ?? String(NOW_SECONDS);
  const body = options.body ?? payloadBytes();
  const signatureHeader = options.signatureHeader ??
    await signature(options.secret ?? CURRENT_SECRET, id, timestamp, body);
  const headers = new Headers({
    "content-type": "application/json",
    "webhook-id": id,
    "webhook-timestamp": timestamp,
    "webhook-signature": signatureHeader,
  });
  const method = options.method ?? "POST";
  return new Request("https://receiver.test/events", {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : body,
  });
}

function baseConfig(
  overrides: Partial<EvolutionWebhookConfig> = {},
): EvolutionWebhookConfig {
  return {
    instanceIds: [INSTANCE_ID],
    secrets: [CURRENT_SECRET],
    processOnce: () => Promise.resolve("processed"),
    now: () => NOW_MS,
    ...overrides,
  };
}

async function expectOutcome(
  response: Response,
  status: number,
  outcome?: WebhookOutcome,
): Promise<void> {
  assertEquals(response.status, status);
  if (outcome !== undefined) {
    const body = await response.json() as { status?: string };
    assertEquals(body.status, outcome);
  }
}

Deno.test("accepts a valid delivery and exposes the signed fields", async () => {
  const deliveries: EvolutionWebhookDelivery[] = [];
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: (delivery) => {
      deliveries.push(delivery);
      return Promise.resolve("processed");
    },
  }));
  const body = payloadBytes();

  const response = await handler(await makeRequest({ body }));

  await expectOutcome(response, 200, "processed");
  assertEquals(deliveries.length, 1);
  assertEquals(deliveries[0].id, "evt-0001");
  assertEquals(deliveries[0].instanceId, INSTANCE_ID);
  assertEquals(deliveries[0].event, "messages.upsert");
  assertEquals(deliveries[0].body.length, body.length);
  assertEquals(deliveries[0].payload["instanceId"], INSTANCE_ID);
});

Deno.test("reports duplicate without applying a second effect", async () => {
  let effects = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      effects += 1;
      return Promise.resolve("duplicate");
    },
  }));

  const response = await handler(await makeRequest());

  await expectOutcome(response, 200, "duplicate");
  assertEquals(effects, 1);
});

Deno.test("rejects a body altered after signing without calling the consumer", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));
  const original = payloadBytes();
  const tampered = payloadBytes(INSTANCE_ID, "messages.deleted");
  const request = await makeRequest({ body: original });
  const tamperedRequest = new Request(request.url, {
    method: "POST",
    headers: request.headers,
    body: tampered,
  });

  const response = await handler(tamperedRequest);

  assertEquals(response.status, 401);
  assertEquals(calls, 0);
});

Deno.test("rejects an expired timestamp without calling the consumer", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));
  const timestamp = String(NOW_SECONDS - 301);

  const response = await handler(await makeRequest({ timestamp }));

  assertEquals(response.status, 401);
  assertEquals(calls, 0);
});

Deno.test("rejects a signed instance outside the allowlist", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));

  const response = await handler(await makeRequest({
    body: payloadBytes("instance-other"),
  }));

  assertEquals(response.status, 403);
  assertEquals(calls, 0);
});

Deno.test("accepts a signature made with the previous secret during rotation", async () => {
  const handler = createEvolutionWebhookHandler(baseConfig({
    secrets: [CURRENT_SECRET, PREVIOUS_SECRET],
  }));

  const response = await handler(await makeRequest({
    secret: PREVIOUS_SECRET,
  }));

  await expectOutcome(response, 200, "processed");
});

Deno.test("accepts a valid signature inside a space-delimited rotation list", async () => {
  const handler = createEvolutionWebhookHandler(baseConfig());
  const body = payloadBytes();
  const id = "evt-rotation";
  const timestamp = String(NOW_SECONDS);
  const valid = await signature(CURRENT_SECRET, id, timestamp, body);
  const bogus = "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

  const response = await handler(await makeRequest({
    id,
    timestamp,
    body,
    signatureHeader: `${bogus} ${valid}`,
  }));

  await expectOutcome(response, 200, "processed");
});

Deno.test("concurrent deliveries of the same id produce one effect", async () => {
  const seen = new Set<string>();
  let effects = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: (delivery) => {
      // Single-process fixture: check, record and increment run in one
      // synchronous step, with no await in between.
      if (seen.has(delivery.id)) return Promise.resolve("duplicate");
      seen.add(delivery.id);
      effects += 1;
      return Promise.resolve("processed");
    },
  }));

  const request = await makeRequest({ id: "evt-concurrent" });
  const responses = await Promise.all(
    Array.from({ length: 10 }, () => handler(request.clone())),
  );
  const outcomes = await Promise.all(
    responses.map(async (response) => {
      assertEquals(response.status, 200);
      return (await response.json() as { status: WebhookOutcome }).status;
    }),
  );

  assertEquals(effects, 1);
  assertEquals(outcomes.filter((outcome) => outcome === "processed").length, 1);
  assertEquals(outcomes.filter((outcome) => outcome === "duplicate").length, 9);
});

Deno.test("returns 503 on a temporary failure so the delivery can be retried", async () => {
  let attempts = 0;
  let effects = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      attempts += 1;
      if (attempts === 1) return Promise.reject(new Error("database unavailable"));
      effects += 1;
      return Promise.resolve("processed");
    },
  }));

  const first = await handler(await makeRequest({
    id: "evt-retry",
    timestamp: String(NOW_SECONDS),
  }));
  assertEquals(first.status, 503);

  const retryTimestamp = String(NOW_SECONDS + 1);
  const retryBody = payloadBytes();
  const retry = await handler(await makeRequest({
    id: "evt-retry",
    timestamp: retryTimestamp,
    body: retryBody,
  }));

  await expectOutcome(retry, 200, "processed");
  assertEquals(attempts, 2);
  assertEquals(effects, 1);
});

Deno.test("rejects a body above the configured limit", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    maxBodyBytes: 32,
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));

  const response = await handler(await makeRequest({
    body: bytesOf(64),
  }));

  assertEquals(response.status, 413);
  assertEquals(calls, 0);
});

Deno.test("rejects correctly signed bytes that are not a JSON object", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));

  const response = await handler(await makeRequest({
    body: encoder.encode("not-json"),
  }));

  assertEquals(response.status, 400);
  assertEquals(calls, 0);
});

Deno.test("rejects a signed body without instanceId or event", async () => {
  let calls = 0;
  const handler = createEvolutionWebhookHandler(baseConfig({
    processOnce: () => {
      calls += 1;
      return Promise.resolve("processed");
    },
  }));

  const response = await handler(await makeRequest({
    body: encoder.encode(JSON.stringify({ instanceId: INSTANCE_ID })),
  }));

  assertEquals(response.status, 400);
  assertEquals(calls, 0);
});

Deno.test("rejects missing signature headers", async () => {
  const handler = createEvolutionWebhookHandler(baseConfig());
  const request = new Request("https://receiver.test/events", {
    method: "POST",
    body: payloadBytes(),
  });

  const response = await handler(request);

  assertEquals(response.status, 400);
});

Deno.test("rejects a non-numeric timestamp", async () => {
  const handler = createEvolutionWebhookHandler(baseConfig());

  const response = await handler(await makeRequest({ timestamp: "yesterday" }));

  assertEquals(response.status, 400);
});

Deno.test("rejects methods other than POST", async () => {
  const handler = createEvolutionWebhookHandler(baseConfig());

  const response = await handler(await makeRequest({ method: "GET" }));

  assertEquals(response.status, 405);
});

Deno.test("rejects invalid configuration at construction time", () => {
  let threw = false;
  try {
    createEvolutionWebhookHandler(baseConfig({ secrets: [] }));
  } catch {
    threw = true;
  }
  assert(threw, "empty secrets must be rejected");

  threw = false;
  try {
    createEvolutionWebhookHandler(baseConfig({
      secrets: [`whsec_${btoa("short")}`],
    }));
  } catch {
    threw = true;
  }
  assert(threw, "secrets shorter than 32 bytes must be rejected");
});
