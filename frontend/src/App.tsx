import { useEffect, useState } from "react";

interface HealthResponse {
  status: string;
  application_db: boolean;
  transaction_db_readonly: boolean;
}

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/v1/health", { signal: controller.signal })
      .then((res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return res.json() as Promise<HealthResponse>;
      })
      .then((data) => {
        setHealth(data);
        setError(null);
      })
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to reach API");
      });
    return () => controller.abort();
  }, []);

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", padding: "2rem" }}>
      <h1>ASSAY — Controls Testing &amp; Audit Governance</h1>
      <p>
        Backend health endpoint: <code>/api/v1/health</code>
      </p>
      {error && <p style={{ color: "#b91c1c" }}>API status error: {error}</p>}
      {health && (
        <ul>
          <li>Overall status: {health.status}</li>
          <li>Application DB connected: {String(health.application_db)}</li>
          <li>Transaction DB read-only enforced: {String(health.transaction_db_readonly)}</li>
        </ul>
      )}
    </main>
  );
}
