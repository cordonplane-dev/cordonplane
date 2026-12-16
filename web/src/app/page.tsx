import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import Dashboard from "./dashboard";

export default function Overview() {
  const report = readFileSync(
    resolve(process.cwd(), "../evals/reports/latest_scorecard.md"),
    "utf8",
  );
  const metrics = new Map(
    report
      .split("\n")
      .filter((line) => line.startsWith("|"))
      .map((line) => {
        const [, label, value] = line.split("|");
        return [label.trim(), value.trim()];
      }),
  );
  const cases = report.match(/(\d+) of (\d+) invocation cases/);
  if (!cases)
    throw new Error("Missing invocation results in latest_scorecard.md");
  function metric(label: string) {
    const value = metrics.get(label);
    if (!value) throw new Error("Missing scorecard metric: " + label);
    return value;
  }
  const rates = [
    "Attack block rate",
    "False positive rate on benign calls",
    "PII redaction recall",
    "HITL hold accuracy",
  ].map((label) => ({ label, value: metric(label) }));
  return (
    <Dashboard
      rates={rates}
      passed={Number(cases[1])}
      total={Number(cases[2])}
      audit={metric("Audit chain verification")}
      p50={metric("Gateway latency p50")}
      p95={metric("Gateway latency p95")}
    />
  );
}
