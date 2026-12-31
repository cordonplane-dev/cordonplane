"use client";

import { createContext, useContext, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  ClipboardCheck,
  FileClock,
  FlaskConical,
  KeyRound,
  LayoutGrid,
  LogOut,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";
import {
  adminClient,
  gateway,
  health,
  messageFor,
  readiness,
  type Admin,
  type Readiness,
} from "../lib/api";

type Probes = { online: boolean; ready?: Readiness; checked: Date };
type Session = { admin: Admin | null; connect: () => void; probes?: Probes };
const Context = createContext<Session | null>(null);

export function useConsole() {
  const session = useContext(Context);
  if (!session) throw new Error("Missing console provider");
  return session;
}

export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      aria-labelledby="dialog-title"
    >
      <div className="flex items-center justify-between mb-5">
        <h2 id="dialog-title">{title}</h2>
        <button aria-label="Close" className="icon" onClick={close}>
          <X size={19} />
        </button>
      </div>
      {children}
    </dialog>
  );
}

function Connection({
  admin,
  change,
  close,
}: {
  admin: Admin | null;
  change: (client: Admin | null) => void;
  close: () => void;
}) {
  const [oidc, setOidc] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  return (
    <Modal title={admin ? "Disconnect admin?" : "Connect admin"} close={close}>
      <p className="muted mb-5 break-all">{gateway}</p>
      {admin ? (
        <>
          <p>
            Disconnecting clears the credential and tenant data from this
            console.
          </p>
          <div className="actions">
            <button onClick={close}>Cancel</button>
            <button className="danger" onClick={() => change(null)}>
              Disconnect
            </button>
          </div>
        </>
      ) : (
        <form
          autoComplete="off"
          onSubmit={async (event) => {
            event.preventDefault();
            const input = event.currentTarget.elements.namedItem(
              "credential",
            ) as HTMLInputElement;
            const client = adminClient(input.value.trim());
            setBusy(true);
            setError("");
            try {
              const identity = await client.me();
              if (identity.actor_type !== (oidc ? "oidc" : "api_key") ||
                  !["viewer", "operator", "admin"].includes(identity.role)) {
                throw new Error("Check the selected sign-in method.");
              }
              if (active.current) change({ ...client, role: identity.role });
            } catch (err) {
              setError(messageFor(err));
              setBusy(false);
            }
          }}
        >
          <div className="actions mb-4" role="group" aria-label="Sign-in method">
            {["Admin API key", "OIDC Bearer Token"].map((label, index) => (
              <button key={label} type="button" disabled={busy}
                aria-pressed={oidc === Boolean(index)}
                className={oidc === Boolean(index) ? "primary" : ""}
                onClick={() => { setOidc(Boolean(index)); setError(""); }}>
                {label}
              </button>
            ))}
          </div>
          <label>
            {oidc ? "JWT with tenant_id claim" : "Admin API key"}
            <input key={String(oidc)}
              name="credential"
              type="password"
              required
              autoComplete="off"
              disabled={busy}
            />
          </label>
          <p className="muted text-sm mt-3">
            Held in memory until you disconnect or reload this tab.
          </p>
          {error && <p role="alert">{error}</p>}
          <div className="actions">
            <button type="button" onClick={close}>
              Cancel
            </button>
            <button className="primary" disabled={busy}>
              {busy ? "Connecting…" : "Connect"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function Console({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  if (path === "/product") return children;
  return <ConsoleShell path={path}>{children}</ConsoleShell>;
}

function ConsoleShell({ children, path }: { children: React.ReactNode; path: string }) {
  const [admin, setAdmin] = useState<Admin | null>(null);
  const [open, setOpen] = useState(false);
  const [probes, setProbes] = useState<Probes>();
  useEffect(() => {
    const controller = new AbortController();
    async function poll() {
      const signal = AbortSignal.any([
        controller.signal,
        AbortSignal.timeout(9000),
      ]);
      const [live, dependencies] = await Promise.allSettled([
        health(signal),
        readiness(signal),
      ]);
      if (!controller.signal.aborted) {
        setProbes({
          online: live.status === "fulfilled" && live.value.status === "ok",
          ready:
            dependencies.status === "fulfilled"
              ? dependencies.value
              : undefined,
          checked: new Date(),
        });
      }
    }
    poll();
    const timer = setInterval(poll, 15000);
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, []);
  function connect() {
    setOpen(true);
  }
  return (
    <Context.Provider value={{ admin, probes, connect }}>
      <header>
        <div className="shell">
          <div className="top">
            <Link href="/" className="brand">
              <ShieldCheck size={30} />
              CordonPlane
            </Link>
            <span className="status" title={gateway}>
              <i className={probes ? (probes.online ? "good" : "bad") : ""} />
              {probes
                ? probes.online
                  ? "Gateway online"
                  : "Gateway offline"
                : "Checking gateway"}
            </span>
            {admin && <span className="rounded border px-2 py-1 text-xs font-semibold uppercase">{admin.role}</span>}
            <button className={admin ? "" : "primary"} onClick={connect}>
              {admin ? <LogOut size={16} /> : <KeyRound size={16} />}
              {admin ? "Disconnect" : "Connect admin"}
            </button>
          </div>
          <nav aria-label="Console">
            <Link href="/" aria-current={path === "/" ? "page" : undefined}>
              <LayoutGrid />
              Overview
            </Link>
            <Link
              href="/policies"
              aria-current={path === "/policies" ? "page" : undefined}
            >
              <SlidersHorizontal />
              Policies
            </Link>
            <Link
              href="/providers"
              aria-current={path === "/providers" ? "page" : undefined}
            >
              <KeyRound /> Providers
            </Link>
            <Link
              href="/hitl"
              aria-current={path === "/hitl" ? "page" : undefined}
            >
              <ClipboardCheck />
              HITL Queue
            </Link>
            <Link
              href="/audit"
              aria-current={path === "/audit" ? "page" : undefined}
            >
              <FileClock />
              Audit Log
            </Link>
            <Link
              href="/playground"
              aria-current={path === "/playground" ? "page" : undefined}
            >
              <FlaskConical />
              Playground
            </Link>
            <Link href="/product">Product</Link>
          </nav>
        </div>
      </header>
      <main className="shell" key={admin ? "connected" : "guest"}>
        {children}
      </main>
      {open && (
        <Connection
          admin={admin}
          close={() => setOpen(false)}
          change={(client) => {
            setAdmin(client);
            setOpen(false);
          }}
        />
      )}
    </Context.Provider>
  );
}
