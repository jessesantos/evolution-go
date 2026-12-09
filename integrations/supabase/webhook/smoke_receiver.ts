/**
 * Local smoke fixture for the Evolution webhook receiver.
 *
 * This is a test adapter, not a production receiver: it keeps deduplication in
 * one process and makes no claim about atomicity across workers. The effect is
 * a synchronous check/record/increment with no await in between, so a single
 * process applies exactly one effect per webhook id.
 *
 * Contract:
 *   - HTTP on :8080
 *   - POST /events through createEvolutionWebhookHandler
 *   - GET  /health -> 200 { "processed": <effects applied> }
 *   - SMOKE_WEBHOOK_SECRET             current whsec_ secret (required)
 *   - SMOKE_WEBHOOK_INSTANCE_ID        allowed instance id (required)
 *   - SMOKE_WEBHOOK_PREVIOUS_SECRET    previous whsec_ secret (optional)
 *
 * Run:
 *   deno run --allow-net --allow-env smoke_receiver.ts
 */

import { createEvolutionWebhookHandler } from "./receiver.ts";

if (
  Deno.env.get("DENO_ENV") === "production" ||
  Deno.env.get("NODE_ENV") === "production"
) {
  console.error("smoke_receiver is a local test fixture and refuses production");
  Deno.exit(1);
}

const secret = Deno.env.get("SMOKE_WEBHOOK_SECRET");
const instanceId = Deno.env.get("SMOKE_WEBHOOK_INSTANCE_ID");
const previousSecret = Deno.env.get("SMOKE_WEBHOOK_PREVIOUS_SECRET");
if (!secret || !instanceId) {
  console.error(
    "SMOKE_WEBHOOK_SECRET and SMOKE_WEBHOOK_INSTANCE_ID are required",
  );
  Deno.exit(1);
}

const seen = new Set<string>();
let processed = 0;

const handler = createEvolutionWebhookHandler({
  instanceIds: [instanceId],
  secrets: previousSecret ? [secret, previousSecret] : [secret],
  processOnce: (delivery) => {
    // Single-process fixture: check, record and increment in one synchronous
    // step. No await happens between them.
    if (seen.has(delivery.id)) return Promise.resolve("duplicate");
    seen.add(delivery.id);
    processed += 1;
    return Promise.resolve("processed");
  },
});

Deno.serve({ hostname: "0.0.0.0", port: 8080 }, (request) => {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/health") {
    return Response.json({ processed });
  }
  if (url.pathname === "/events") {
    return handler(request);
  }
  return new Response("not found", { status: 404 });
});
