import { useState } from "react";

const API = "http://localhost:5000";

function decodePart(part) {
  try {
    const normalized = part.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(normalized));
  } catch {
    return null;
  }
}

export default function App() {
  const [mode, setMode] = useState("vulnerable");
  const [token, setToken] = useState("");
  const [rotatedRefresh, setRotatedRefresh] = useState("");
  const [logs, setLogs] = useState([]);

  const addLog = (entry) => {
    setLogs((prev) => [{ time: new Date().toLocaleTimeString(), ...entry }, ...prev]);
  };

  const parts = token ? token.split(".") : [];
  const headerObj = parts[0] ? decodePart(parts[0]) : null;
  const payloadObj = parts[1] ? decodePart(parts[1]) : null;

  async function handleLogin() {
    const res = await fetch(`${API}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ username: "student", mode }),
    });
    const data = await res.json();
    const nextToken = data.token || data.accessToken || "";
    setToken(nextToken);
    addLog({ action: "POST /api/login", status: res.status, detail: data.message || JSON.stringify(data) });
  }

  async function checkProfile(customToken = token) {
    const res = await fetch(`${API}/api/profile`, {
      headers: {
        "x-mode": mode,
        ...(customToken ? { Authorization: `Bearer ${customToken}` } : {}),
      },
      credentials: "include",
    });
    const data = await res.json();
    addLog({ action: "GET /api/profile", status: res.status, detail: data.access || data.error });
  }

  async function runAlgNoneForge() {
    const forgedHeader = btoa(JSON.stringify({ alg: "none", typ: "JWT" })).replace(/=/g, "");
    const forgedPayload = btoa(
      JSON.stringify({ ...(payloadObj || { sub: "student" }), role: "admin" })
    ).replace(/=/g, "");
    const forgedToken = `${forgedHeader}.${forgedPayload}.`;
    setToken(forgedToken);
    await checkProfile(forgedToken);
  }

  function testCookieXss() {
    const visibleCookies = document.cookie || "(empty or blocked by HttpOnly)";
    addLog({
      action: "XSS document.cookie read",
      status: document.cookie ? "VULNERABLE" : "BLOCKED",
      detail: visibleCookies,
    });
  }

  async function testRefreshAndReplay() {
    const res = await fetch(`${API}/api/refresh`, {
      method: "POST",
      credentials: "include",
    });
    const data = await res.json();
    addLog({ action: "POST /api/refresh", status: res.status, detail: data.message || data.error });

    if (rotatedRefresh) {
      const replayRes = await fetch(`${API}/api/refresh`, {
        method: "POST",
        headers: { "x-old-refresh": rotatedRefresh },
        credentials: "include",
      });
      const replayData = await replayRes.json();
      addLog({ action: "Replay old refresh", status: replayRes.status, detail: replayData.error || "Reused" });
    } else if (res.ok) {
      setRotatedRefresh("rotated-once");
    }
  }

  return (
    <div style={{ fontFamily: "sans-serif", maxWidth: 900, margin: "24px auto", padding: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h2>JWT & Session Hijacking Playground</h2>
        <button
          onClick={() => setMode((m) => (m === "vulnerable" ? "hardened" : "vulnerable"))}
          style={{
            padding: "8px 14px",
            background: mode === "vulnerable" ? "#dc2626" : "#16a34a",
            color: "#fff",
            border: "none",
            borderRadius: 6,
            cursor: "pointer",
          }}
        >
          Mode: {mode.toUpperCase()}
        </button>
      </div>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 16 }}>
        <button onClick={handleLogin}>1. Login</button>
        <button onClick={() => checkProfile()}>2. Call /api/profile</button>
        <button onClick={runAlgNoneForge}>Attack: alg: none Forge</button>
        <button onClick={testCookieXss}>Attack: Read document.cookie</button>
        <button onClick={testRefreshAndReplay}>Test Refresh / Replay</button>
      </div>

      <div style={{ marginTop: 20, padding: 12, border: "1px solid #ccc", borderRadius: 8 }}>
        <strong>JWT Inspector</strong>
        <p style={{ wordBreak: "break-all", fontSize: 12 }}>
          <span style={{ color: "#b91c1c" }}>{parts[0] || ""}</span>
          {parts[0] ? "." : ""}
          <span style={{ color: "#1d4ed8" }}>{parts[1] || ""}</span>
          {parts[1] ? "." : ""}
          <span style={{ color: "#047857" }}>{parts[2] || ""}</span>
        </p>
        <pre style={{ fontSize: 12, background: "#f4f4f5", padding: 8 }}>
          {JSON.stringify({ header: headerObj, payload: payloadObj }, null, 2)}
        </pre>
      </div>

      <div style={{ marginTop: 20, padding: 12, border: "1px solid #ccc", borderRadius: 8 }}>
        <strong>Live Trace Log</strong>
        {logs.map((item, idx) => (
          <div key={idx} style={{ fontSize: 13, marginTop: 6, borderBottom: "1px solid #eee", paddingBottom: 4 }}>
            [{item.time}] <b>{item.action}</b> → <span>{item.status}</span> — {item.detail}
          </div>
        ))}
      </div>
    </div>
  );
}