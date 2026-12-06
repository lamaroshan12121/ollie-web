import { createHmac, timingSafeEqual } from "node:crypto";

// Proves the request really came from Slack (and isn't a replay).
function verifySlackSignature(
  rawBody: string,
  timestamp: string | null,
  signature: string | null
): boolean {
  const secret = process.env.SLACK_SIGNING_SECRET;
  if (!secret || !timestamp || !signature) return false;

  const ageSeconds = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!Number.isFinite(ageSeconds) || ageSeconds > 300) return false;

  const expected =
    "v0=" + createHmac("sha256", secret).update(`v0:${timestamp}:${rawBody}`).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && timingSafeEqual(a, b);
}

class TokenExpiredError extends Error {}

// Must match ESCALATE_AFTER in the ollie repo (src/trigger/incident.ts).
// trigger.dev may still answer "success" for a token that already timed out,
// so we also judge expiry from the age of the Slack message.
const APPROVAL_WINDOW_SECONDS = 180;

// Releases the waiting incident workflow. Plain HTTP call, no SDK.
// Throws TokenExpiredError if trigger.dev did not accept the completion
// (for example the 3-minute approval window already closed).
async function completeWaitpoint(tokenId: string, data: unknown): Promise<void> {
  const key = process.env.TRIGGER_SECRET_KEY;
  if (!key) throw new Error("TRIGGER_SECRET_KEY is not set");

  const res = await fetch(
    `https://api.trigger.dev/api/v1/waitpoints/tokens/${tokenId}/complete`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
      body: JSON.stringify({ data }),
      signal: AbortSignal.timeout(8000),
    }
  );
  if (!res.ok) throw new Error(`Trigger.dev complete failed: HTTP ${res.status}`);
  const body = (await res.json().catch(() => null)) as { success?: boolean } | null;
  if (!body || body.success !== true) throw new TokenExpiredError("Token already completed or expired");
}

type SlackBlock = { type: string; [key: string]: unknown };
type SlackAction = { action_id: string; value?: string };
type SlackPayload = {
  type: string;
  user?: { id: string };
  actions?: SlackAction[];
  response_url?: string;
  message?: { ts?: string; blocks?: SlackBlock[] };
};

// Posts a follow-up message in the channel (keeps the original visible).
async function reply(responseUrl: string | undefined, text: string) {
  if (!responseUrl) return;
  await fetch(responseUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ response_type: "in_channel", replace_original: false, text }),
  }).catch(() => {});
}

// Rewrites the original message: keeps the diagnosis, removes the buttons,
// and adds a status line. This makes a second click impossible.
async function markDecided(payload: SlackPayload, statusText: string) {
  const responseUrl = payload.response_url;
  if (!responseUrl) return;

  const originalBlocks = payload.message?.blocks;
  if (!originalBlocks || originalBlocks.length === 0) {
    await reply(responseUrl, statusText);
    return;
  }

  const blocks: SlackBlock[] = [
    ...originalBlocks.filter((b) => b.type !== "actions"),
    { type: "context", elements: [{ type: "mrkdwn", text: statusText }] },
  ];

  await fetch(responseUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ replace_original: true, text: "Incident update", blocks }),
  }).catch(() => {});
}

export async function POST(request: Request) {
  const rawBody = await request.text();

  if (
    !verifySlackSignature(
      rawBody,
      request.headers.get("x-slack-request-timestamp"),
      request.headers.get("x-slack-signature")
    )
  ) {
    return new Response("Invalid signature", { status: 401 });
  }

  const payloadText = new URLSearchParams(rawBody).get("payload");
  if (!payloadText) return new Response("Missing payload", { status: 400 });

  let payload: SlackPayload;
  try {
    payload = JSON.parse(payloadText) as SlackPayload;
  } catch {
    return new Response("Bad payload", { status: 400 });
  }

  if (payload.type !== "block_actions") return new Response("Ignored", { status: 200 });

  const action = payload.actions?.[0];
  const userId = payload.user?.id;
  if (!action || !userId) return new Response("Bad payload", { status: 400 });

  // Only the configured approver may act.
  const approver = process.env.SLACK_APPROVER_USER_ID;
  if (!approver || userId !== approver) {
    await reply(payload.response_url, `<@${userId}> is not allowed to approve actions for Ollie.`);
    return new Response("", { status: 200 });
  }

  const tokenId = action.value ?? "";
  if (!/^waitpoint_[A-Za-z0-9]+$/.test(tokenId)) {
    return new Response("Bad token", { status: 400 });
  }

  const decision =
    action.action_id === "ollie_approve"
      ? "approve"
      : action.action_id === "ollie_dismiss"
        ? "dismiss"
        : null;
  if (!decision) return new Response("Unknown action", { status: 400 });

  try {
    const postedAt = Number(payload.message?.ts);
    if (Number.isFinite(postedAt) && Date.now() / 1000 - postedAt > APPROVAL_WINDOW_SECONDS) {
      throw new TokenExpiredError("Approval window closed");
    }
    await completeWaitpoint(tokenId, { decision, userId });
    await markDecided(
      payload,
      decision === "approve"
        ? `Approved by <@${userId}>. Ollie is continuing.`
        : `Dismissed by <@${userId}>.`
    );
  } catch (err) {
    if (err instanceof TokenExpiredError) {
      await markDecided(
        payload,
        `Too late: this request expired before <@${userId}> responded, so no action was taken. Ollie has already escalated.`
      );
      return new Response("", { status: 200 });
    }
    // Log the real reason in Vercel's function logs (never includes secrets).
    console.error(
      "completeWaitpoint failed:",
      err instanceof Error ? `${err.name}: ${err.message}` : String(err)
    );
    await reply(payload.response_url, "Ollie could not release that request. Check the function logs.");
  }

  return new Response("", { status: 200 });
}