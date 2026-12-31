import Link from "next/link";
import { ArrowDown, ArrowUpRight, CirclePlay, ShieldCheck } from "lucide-react";
import Preview from "./preview";
import { DEMO_VIDEO_URL } from "./video";
import "./product.css";

export const metadata = { title: "CordonPlane | AI agent gateway" };

const stages = [
  "Auth", "PII Redact", "CEL Policy", "HITL Gate",
  "Budget Reserve", "Upstream", "Output Redact", "Audit Append",
];

const metrics = [
  ["26.51 ms", "Deterministic p95", "50 ms target · excludes Presidio"],
  ["2,186.45 ms", "Full pipeline p95", "Includes input and output redaction"],
  ["246.09 MB", "Peak process RSS", "Across all load runs"],
  ["34/34", "Expected outcomes", "Offline invocation cases"],
];

function GatewayDiagram() {
  return (
    <svg viewBox="0 0 440 320" aria-hidden="true" className="cp-diagram">
      <defs>
        <pattern id="points" width="16" height="16" patternUnits="userSpaceOnUse">
          <circle cx="8" cy="8" r="1" fill="#394755" />
        </pattern>
        <linearGradient id="plate" x2="1" y2="1">
          <stop stopColor="#26374a" /><stop offset="1" stopColor="#101923" />
        </linearGradient>
      </defs>
      <rect width="440" height="320" fill="url(#points)" />
      <g fill="none" stroke="#8293a6" strokeWidth="1.5">
        <path d="M15 165h42l55 -32M425 165h-42l-55 32" />
        {[224, 162, 100].map((y, i) => (
          <g key={y} transform={`translate(220 ${y})`} stroke={i === 1 ? "#77c5af" : "#617489"}>
            <path d="M-132 0v11L0 81l132-70V0" fill="#111d2a" />
            <path d="M-132 0 0-70 132 0 0 70Z" fill={i === 1 ? "#20463f" : "url(#plate)"} />
            <path d="M-108 0 0-57 108 0 0 57Z" strokeDasharray="3 6" />
            <path d="M-105 20l16 8" stroke="#9ce2cc" strokeWidth="3" />
          </g>
        ))}
        <circle cx="15" cy="165" r="5" fill="#0a101a" />
        <circle cx="425" cy="165" r="5" fill="#8ad6be" />
      </g>
      <ShieldCheck x="187" y="67" width="66" height="66" color="#a1e0cc" strokeWidth="1.4" />
    </svg>
  );
}

function Walkthrough() {
  const video = URL.canParse(DEMO_VIDEO_URL) ? new URL(DEMO_VIDEO_URL) : null;
  return (
    <section id="walkthrough" className="cp-card">
      <h2><CirclePlay />
        {video?.protocol === "https:" && !video.username && !video.password ? (
          <a href={video.href} target="_blank" rel="noopener noreferrer">Watch the 3-minute walkthrough ↗</a>
        ) : "3-minute walkthrough video coming soon"}
      </h2>
      <p>Gateway architecture · Enforcement demo · Audit chain verification · Offline benchmark limits</p>
    </section>
  );
}

export default function Product() {
  return (
    <div className="cp-product shell">
      <div className="cp-bar">
        <span className="brand"><ShieldCheck size={27} /> CordonPlane</span>
        <a href="#walkthrough">Walkthrough</a>
        <Link href="/">Console <ArrowUpRight size={16} /></Link>
      </div>
      <main>
        <section className="cp-hero">
          <div>
            <span className="cp-label">AI agent gateway</span>
            <h1>Control what your<br />agents can do.</h1>
            <p>CordonPlane checks each tool call against policy, masks personal data, enforces budgets and pauses sensitive actions for human approval. A tamper-evident audit chain records the decisions.</p>
            <div className="cp-actions">
              <Link href="/">Open console <ArrowUpRight size={18} /></Link>
              <a href="#preview">Try the preview <ArrowDown size={16} /></a>
            </div>
          </div>
          <GatewayDiagram />
        </section>
        <Preview />
        <section className="cp-block">
          <h2>How a request moves through the gateway</h2>
          <ol className="cp-flow">
            {stages.map(stage => <li key={stage}>{stage}</li>)}
          </ol>
        </section>
        <section className="cp-block">
          <h2>Offline measurements</h2>
          <p>One tenant, concurrent bursts. Both latency figures exclude upstream HTTP wait. Only deterministic p95 has a 50 ms target.</p>
          <dl className="cp-metrics">
            {metrics.map(([value, name, detail]) => (
              <div key={name}><dt>{name}</dt><dd>{value}</dd><dd>{detail}</dd></div>
            ))}
          </dl>
          <p>The harness used SQLite and in-memory counters. Hosted performance may differ.</p>
        </section>
        <Walkthrough />
        <section className="cp-block">
          <h2>Public demo limits</h2>
          <p>The free demo uses synthetic data. After 15 minutes idle, a cold start can take about 93 seconds. Tenant operations require private credentials.</p>
          <p>Clerk OIDC, SIEM webhooks, external S3 anchoring and paid LLM providers were tested offline and are disabled on the public demo.</p>
        </section>
      </main>
    </div>
  );
}
