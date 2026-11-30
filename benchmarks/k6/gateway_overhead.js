// k6 performance and quota-race benchmark for ToolGate (docs/EVALUATION.md Layer 6)
// Usage: k6 run benchmarks/k6/gateway_overhead.js

import http from "k6/http";
import { check } from "k6";

const BASE_URL = __ENV.TOOLGATE_URL || "http://localhost:8080";
const READER_KEY = __ENV.TOOLGATE_READER_KEY || "tg_dev_reader_key";

export const options = {
  scenarios: {
    sustained_gateway_overhead: {
      executor: "constant-arrival-rate",
      rate: 350,
      timeUnit: "1s",
      duration: "30s",
      preAllocatedVUs: 30,
      maxVUs: 80,
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(50)<5", "p(99)<15"],
  },
};

export default function () {
  const sessionBucket = `k6-vu-${__VU}-win-${Math.floor(__ITER / 40)}`;
  const payload = JSON.stringify({
    args: { customer_id: (__ITER % 100) + 1 },
  });
  const params = {
    headers: {
      "Content-Type": "application/json",
      "X-ToolGate-Key": READER_KEY,
      "X-Session-Id": sessionBucket,
    },
  };

  const res = http.post(`${BASE_URL}/v1/tools/crm/get_customer/invoke`, payload, params);
  check(res, {
    "status is 200": (r) => r.status === 200,
    "decision contains rule_id and audit_id": (r) => {
      const body = r.json();
      return Boolean(body && body.decision && body.decision.rule_id && body.decision.audit_id);
    },
  });
}
