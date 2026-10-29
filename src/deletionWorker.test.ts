import { describe, expect, it, vi } from "vitest";
import { AckPolicy, DeliverPolicy } from "@nats-io/jetstream";
import { getOrCreateDeletionResultConsumer, parseDeletionResult, superviseDeletionResults } from "./deletionWorker.js";

const ack = {
  event_id: "0190f0a0-1234-7123-8123-123456789abc",
  request_id: "0190f0a0-5678-7123-8123-123456789abc",
  service: "notify",
  status: "completed",
  occurred_at: "2026-10-29T10:00:00.000Z",
};

describe("account deletion result delivery", () => {
  it("accepts the cross-service ACK contract and rejects malformed or incomplete ACKs", () => {
    expect(parseDeletionResult(ack)).toEqual(ack);
    expect(() => parseDeletionResult({ ...ack, service: "web" })).toThrow("invalid_deletion_ack");
    expect(() => parseDeletionResult({ ...ack, event_id: "x" })).toThrow("invalid_deletion_ack");
    const { occurred_at: _omitted, ...missingTimestamp } = ack;
    expect(() => parseDeletionResult(missingTimestamp)).toThrow("invalid_deletion_ack");
  });

  it("retries consumer acquisition after the stream or durable is temporarily unavailable", async () => {
    let stopped = false;
    let lookups = 0;
    let delivered = 0;
    const getMessages = vi.fn(async () => {
      lookups++;
      if (lookups === 1) throw new Error("not provisioned yet");
      return (async function* () {
        yield "ack";
        delivered++;
        stopped = true;
      })();
    });
    const wait = vi.fn(async () => undefined);

    await superviseDeletionResults(getMessages, async () => undefined, () => stopped, wait, () => undefined);

    expect(getMessages).toHaveBeenCalledTimes(2);
    expect(wait).toHaveBeenCalledTimes(1);
    expect(delivered).toBe(1);
  });

  it("creates only its missing durable on the existing stream and consumes an ACK", async () => {
    const ackMessage = { data: new TextEncoder().encode(JSON.stringify(ack)), ack: vi.fn(), nak: vi.fn() };
    const messages = (async function* () { yield ackMessage; })();
    const consumer = {
      info: vi.fn().mockResolvedValue({ config: {
        durable_name: "auth-deletion-results",
        filter_subject: "app.account.deletion_result.v1",
        ack_policy: AckPolicy.Explicit,
      } }),
      consume: vi.fn().mockResolvedValue(messages),
    };
    const manager = {
      streams: { info: vi.fn().mockResolvedValue({}) },
      consumers: {
        add: vi.fn().mockResolvedValue({}),
      },
    } as unknown as Parameters<typeof getOrCreateDeletionResultConsumer>[0];
    const js = { consumers: { get: vi.fn().mockRejectedValueOnce(new Error("durable absent")).mockResolvedValue(consumer) } } as unknown as Parameters<typeof getOrCreateDeletionResultConsumer>[1];

    const resultConsumer = await getOrCreateDeletionResultConsumer(manager, js, "ACCOUNT_LIFECYCLE", "auth-deletion-results");
    const consumed = await resultConsumer.consume();
    for await (const message of consumed) message.ack();

    expect(manager.streams.info).toHaveBeenCalledWith("ACCOUNT_LIFECYCLE");
    expect(manager.consumers.add).toHaveBeenCalledWith("ACCOUNT_LIFECYCLE", expect.objectContaining({
      durable_name: "auth-deletion-results",
      filter_subject: "app.account.deletion_result.v1",
      ack_policy: AckPolicy.Explicit,
      deliver_policy: DeliverPolicy.All,
      max_deliver: -1,
    }));
    expect(ackMessage.ack).toHaveBeenCalledOnce();
  });

  it("refuses an existing durable with a mismatched filter or ACK policy", async () => {
    const consumer = { info: vi.fn().mockResolvedValue({ config: {
      durable_name: "auth-deletion-results", filter_subject: "app.account.>", ack_policy: AckPolicy.All,
    } }) };
    const manager = { consumers: { add: vi.fn() } } as unknown as Parameters<typeof getOrCreateDeletionResultConsumer>[0];
    const js = { consumers: { get: vi.fn().mockResolvedValue(consumer) } } as unknown as Parameters<typeof getOrCreateDeletionResultConsumer>[1];
    await expect(getOrCreateDeletionResultConsumer(manager, js, "ACCOUNT_LIFECYCLE", "auth-deletion-results"))
      .rejects.toThrow("auth_deletion_result_consumer_config_mismatch");
    expect(manager.consumers.add).not.toHaveBeenCalled();
  });
});
