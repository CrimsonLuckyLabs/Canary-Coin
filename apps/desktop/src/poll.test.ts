import assert from "node:assert/strict";
import test from "node:test";
import {
  classifyPollError,
  nextFailureCount,
  OFFLINE_AFTER_FAILURES,
  shouldShowOffline,
} from "./poll.ts";

test("unauthorized stays distinct from a dropped connection", () => {
  assert.equal(classifyPollError(new Error("unauthorized")), "unauthorized");
});

test("macOS and browser fetch failures count as unreachable", () => {
  assert.equal(classifyPollError(new TypeError("Load failed")), "unreachable");
  assert.equal(classifyPollError(new TypeError("Failed to fetch")), "unreachable");
  const aborted = new Error("The local node timed out.");
  aborted.name = "AbortError";
  assert.equal(classifyPollError(aborted), "unreachable");
  assert.equal(classifyPollError(new SyntaxError("Unexpected end of JSON input")), "unreachable");
});

test("an RPC method error is not treated as a dead node", () => {
  assert.equal(classifyPollError(new Error("wallet locked")), "rpc");
  assert.equal(classifyPollError(new Error("no wallet")), "rpc");
});

test("a single hiccup does not trip offline, three misses do, success resets", () => {
  let failures = 0;
  failures = nextFailureCount(failures, false);
  assert.equal(shouldShowOffline(failures), false);
  failures = nextFailureCount(failures, false);
  assert.equal(shouldShowOffline(failures), false);
  failures = nextFailureCount(failures, false);
  assert.equal(failures, OFFLINE_AFTER_FAILURES);
  assert.equal(shouldShowOffline(failures), true);
  failures = nextFailureCount(failures, true);
  assert.equal(failures, 0);
  assert.equal(shouldShowOffline(failures), false);
});
