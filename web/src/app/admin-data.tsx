import { useEffect, useState } from "react";
import { LockKeyhole } from "lucide-react";
import { messageFor } from "../lib/api";
import { useConsole } from "./console";

export function AdminPrompt({ title }: { title: string }) {
  const { connect } = useConsole();
  return (
    <>
      <div className="heading">
        <h1>{title}</h1>
      </div>
      <section className="panel empty">
        <LockKeyhole className="mx-auto mb-4" />
        <h2>Admin access required</h2>
        <p className="muted my-4">
          Connect with your tenant’s admin API key to view {title.toLowerCase()}
          .
        </p>
        <button className="primary" onClick={connect}>
          Connect admin
        </button>
      </section>
    </>
  );
}

// Only display results for the current filter or page, even if requests finish out of order.
export function useRows<T>(load: () => Promise<T[]>) {
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState<{
    load: typeof load;
    revision: number;
    rows?: T[];
    error?: string;
  }>();
  useEffect(() => {
    let active = true;
    load()
      .then((rows) => {
        if (active) setResult({ load, revision, rows });
      })
      .catch((error) => {
        if (active) setResult({ load, revision, error: messageFor(error) });
      });
    return () => {
      active = false;
    };
  }, [load, revision]);
  const current =
    result?.load === load && result.revision === revision ? result : undefined;
  return {
    rows: current?.rows,
    error: current?.error,
    loading: !current,
    refresh: () => setRevision((n) => n + 1),
  };
}

export function Digest({ value }: { value: string }) {
  return (
    <code className="whitespace-nowrap" title={value}>
      {value.slice(0, 12)}…
    </code>
  );
}
