// Inspect the local Durable Object's actual event stream separately from
// client-visible replies. Never forward synthetic event logs to CI output.
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";

const logs=execFileSync(process.execPath,["tests/integration.mjs"],{encoding:"utf8"});
const events=logs.split(/\r?\n/).filter(line=>line.startsWith("{") && line.includes('"score":')).map(line=>JSON.parse(line));
const alerts=events.filter(e=>e.qualified);
assert.equal(alerts.length,7);
assert.equal(alerts.filter(e=>e.local_only).length,6);
assert.equal(new Set(alerts.map(e=>e.source)).size,7);
assert(alerts.every(e=>e.level==="alert" && e.score===90 && e.escalated && e.outcome==="qualified"));
for(const reason of ["decoy_token_forged","decoy_token_redirected","restricted_action","attack_payload"])
  assert(alerts.some(e=>e.reasons.includes(reason)),reason);
const held=events.filter(e=>e.outcome==="suppressed");
assert.equal(held.length,3);
assert(held.every(e=>!e.qualified && e.level==="review" && e.reasons.includes("source_excluded")));
assert(events.every(e=>!("behavior" in e || "unverified_product" in e)));
assert(!logs.includes("eyJ") && !logs.includes("1.0.0."));
console.log("Verified live and shadow decisions, exclusions, privacy and intercepted reporting.");
