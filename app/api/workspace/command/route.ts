import type { NextRequest } from "next/server";
import { z } from "zod";
import { guardBody, json, readJson } from "@/lib/http";
import { RATE_LIMITS } from "@/lib/security/traffic";
import { HELP_TEXT, parseCommand, releaseAuthorized, RELEASE_PHRASE } from "@/lib/workspace/copilot";
import { sessionFrom } from "@/lib/workspace/http";
import { disconnectMailbox, syncMailbox } from "@/lib/workspace/mail";
import { getStore } from "@/lib/workspace/store";

export const dynamic = "force-dynamic";

const schema = z.object({ command: z.string().trim().min(1).max(300) });

/** The copilot terminal. Every action lands in the append-only activity log. */
export async function POST(req: NextRequest) {
  const session = await sessionFrom(req);
  if (!session) return json({ ok: false, error: "Sign in to use the terminal." }, 401);

  const parsed = await readJson(req);
  if (!parsed.ok) return parsed.res;
  const blocked = await guardBody(req, "/api/workspace/command", parsed.data, RATE_LIMITS.workspace);
  if (blocked) return blocked;

  const input = schema.safeParse(parsed.data);
  if (!input.success) return json({ ok: false, error: "Type a command. Try 'help'." }, 400);

  const store = getStore();
  const userId = session.account.id;
  const now = Date.now();
  const intent = parseCommand(input.data.command);
  const reply = async (text: string, extra: Record<string, unknown> = {}) => {
    await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "user", action: `terminal.${intent.kind}`, detail: input.data.command.slice(0, 300) });
    return json({ ok: true, reply: text, refresh: true, ...extra });
  };

  switch (intent.kind) {
    case "help":
      return reply(HELP_TEXT);

    case "status": {
      const [messages, mail, activity] = await Promise.all([store.messagesForUser(userId), store.mailAccountForUser(userId), store.activityForUser(userId, 1)]);
      const quarantined = messages.filter((m) => m.quarantined).length;
      return reply(
        [
          `mailbox: ${mail ? mail.email : "not connected"}`,
          `stored messages: ${messages.length} (${quarantined} quarantined)`,
          `last sync: ${mail?.lastSyncAt ? new Date(mail.lastSyncAt).toISOString() : "never"}`,
          `last action: ${activity[0] ? activity[0].action : "none"}`,
        ].join("\n"),
      );
    }

    case "scan": {
      const result = await syncMailbox({ store, userId });
      return reply(
        result.errors.length
          ? `scan finished with errors:\n${result.errors.join("\n")}`
          : `scanned ${result.scanned} new message(s). ${result.quarantined} quarantined.`,
      );
    }

    case "release": {
      const messages = await store.messagesForUser(userId);
      const target = messages.find((m) => m.id === intent.messageId);
      if (!target) return reply(`No stored message with id ${intent.messageId}.`);
      if (!target.quarantined) return reply(`Message ${intent.messageId} is not quarantined.`);
      const auth = releaseAuthorized(intent.phrase);
      if (!auth.ok) return reply(auth.error ?? `Sign-off required. Type: release ${intent.messageId} "${RELEASE_PHRASE}"`);
      const released = await store.releaseMessage(userId, intent.messageId, auth.method, intent.phrase, now);
      if (!released) return reply("Release failed: the message is no longer stored.");
      await store.logActivity({
        id: crypto.randomUUID(),
        userId,
        at: now,
        actor: "user",
        action: "quarantine.released",
        detail: `${target.subject.slice(0, 120)} · ${auth.method} sign-off`,
      });
      return reply(`Released "${target.subject}" with ${auth.method} sign-off. It is logged.`, { released: intent.messageId });
    }

    case "revoke": {
      const sessions = (await store.sessionsForUser(userId)).filter((s) => !s.revokedAt && s.id !== session.session.id);
      const revoked = await store.revokeSessions(sessions.map((s) => s.id), now);
      await store.logActivity({ id: crypto.randomUUID(), userId, at: now, actor: "user", action: "sessions.revoked", detail: `${revoked} other session(s) revoked from the terminal` });
      return reply(`Revoked ${revoked} other session(s). This one stays open.`);
    }

    case "disconnect": {
      const result = await disconnectMailbox({ store, userId });
      return reply(`Gmail disconnected. ${result.deleted} stored message(s) deleted.${result.revoked ? " Google grant revoked." : ""}`);
    }

    default:
      return reply(`I do not recognise that. Type 'help' for the commands.`);
  }
}
