"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowUpRight,
  ClipboardCheck,
  Database,
  FileClock,
  Layers,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { useConsole } from "./console";
import { gateway, messageFor } from "../lib/api";

type Score = {
  rates: { label: string; value: string }[];
  passed: number;
  total: number;
  audit: string;
  p50: string;
  p95: string;
};

function TenantSummary() {
  const { admin, connect } = useConsole();
  const [counts, setCounts] = useState<number[]>();
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (!admin) return;
    let active = true;
    Promise.all([
      admin.policies(),
      admin.pending(),
      admin.auditCount(),
      admin.providers(),
    ])
      .then(([policies, pending, events, providers]) => {
        if (active)
          setCounts([
            policies.length,
            pending.length,
            events,
            providers.filter((p) => p.is_active).length,
          ]);
      })
      .catch((err) => {
        if (active) setError(messageFor(err));
      });
    return () => {
      active = false;
    };
  }, [admin, refresh]);
  const items = [
    { name: "Policies", icon: SlidersHorizontal },
    { name: "Pending approvals", icon: ClipboardCheck },
    { name: "Audit events", icon: FileClock },
    { name: "Active providers", icon: KeyRound },
  ];
  return (
    <>
      <div className="heading">
        <h1>Security overview</h1>
        {admin ? (
          <button
            onClick={() => {
              setCounts(undefined);
              setError("");
              setRefresh(refresh + 1);
            }}
          >
            <RefreshCw size={15} />
            Refresh counts
          </button>
        ) : (
          <button className="textButton" onClick={connect}>
            <LockKeyhole size={14} />
            Connect to view tenant data
          </button>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {items.map(({ name, icon: Icon }, index) => (
          <article className="panel summary" key={name}>
            <div className="tile">
              <Icon size={21} />
            </div>
            <div>
              <h3>{name}</h3>
              <strong>
                {counts
                  ? counts[index].toLocaleString()
                  : admin && !error
                    ? "…"
                    : "—"}
              </strong>
            </div>
            {(index === 0 || index === 3) && (
              <Link
                aria-label={
                  index === 0 ? "Manage policies" : "Manage providers"
                }
                href={index === 0 ? "/policies" : "/providers"}
              >
                <ArrowUpRight size={19} />
              </Link>
            )}
          </article>
        ))}
      </div>
    </>
  );
}

function Services() {
  const { probes } = useConsole();
  const services = [
    {
      name: "Gateway",
      icon: Server,
      status: probes?.online ? "ok" : "unavailable",
    },
    { name: "PostgreSQL", icon: Database, status: probes?.ready?.database },
    { name: "Redis", icon: Layers, status: probes?.ready?.redis },
  ];
  return (
    <section className="panel services">
      <div className="panelHead">
        <h2>
          <Activity />
          Service health
        </h2>
      </div>
      <p className="endpoint">{gateway}</p>
      {services.map(({ name, icon: Icon, status }) => (
        <div className="service" key={name}>
          <Icon size={18} />
          {name}
          <span
            className={
              "badge " +
              (!probes || !status ? "" : status === "ok" ? "good" : "bad")
            }
          >
            <i />
            {!probes
              ? "Checking"
              : !status
                ? "Unknown"
                : status === "ok"
                  ? "Ready"
                  : "Unavailable"}
          </span>
        </div>
      ))}
      <div className="muted flex gap-2 items-center text-xs mt-5">
        <RefreshCw size={13} />
        {probes
          ? "Checked " + probes.checked.toLocaleTimeString() + " · Every 15s"
          : "Checking services…"}
      </div>
    </section>
  );
}

export default function Dashboard({
  rates,
  passed,
  total,
  audit,
  p50,
  p95,
}: Score) {
  return (
    <>
      <TenantSummary />
      <div className="dashboard">
        <section className="panel benchmark">
          <div className="panelHead">
            <h2>
              <ShieldCheck />
              Security benchmark
            </h2>
            <span className="tag">Offline scorecard</span>
          </div>
          <div className="results">
            <div
              className="ring"
              style={{
                background:
                  "conic-gradient(var(--mint) " +
                  (100 * passed) / total +
                  "%, #283446 0)",
              }}
            >
              <div>
                <strong>
                  {passed}
                  <span> / {total}</span>
                </strong>
                Cases passed
              </div>
            </div>
            <div className="grow">
              {rates.map(({ label, value }) => {
                const [rate, count] = value.split(" ");
                return (
                  <div className="metric" key={label}>
                    <span>{label}</span>
                    <strong>{rate}</strong>
                    <small>{count}</small>
                  </div>
                );
              })}
            </div>
          </div>
          <div className="stats">
            <div>
              Audit chain
              <strong className={audit === "PASS" ? "good" : "bad"}>
                {audit}
              </strong>
            </div>
            <div>
              Latency p50<strong>{p50}</strong>
            </div>
            <div>
              Latency p95<strong>{p95}</strong>
            </div>
          </div>
        </section>
        <Services />
      </div>
    </>
  );
}
