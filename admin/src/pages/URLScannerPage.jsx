import { useState } from "react";
import { PageHeader } from "../components/AppLayout.jsx";
import { api } from "../services/api.js";

function Verdict({ value }) {
  const tone = value === "phishing" ? "verdict-red" : value === "suspicious" ? "verdict-amber" : "verdict-green";
  return <span className={`verdict ${tone}`}>{value}</span>;
}

function Score({ value }) {
  const tone = value >= 70 ? "score-red" : value >= 30 ? "score-amber" : "score-green";
  return <span className={`scan-score ${tone}`}>{value}<small>/100</small></span>;
}

function percentage(value) {
  return Number.isFinite(value) ? `${(value * 100).toFixed(1)}%` : "Not reported";
}

export default function URLScannerPage({ onApiStatus }) {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [reportOpen, setReportOpen] = useState(false);
  const [reporting, setReporting] = useState(false);
  const [reportMessage, setReportMessage] = useState("");

  async function scan(event) {
    event.preventDefault();
    const candidate = url.trim();
    setError("");
    setReportMessage("");
    setResult(null);
    if (!candidate) {
      setError("Enter a URL to scan.");
      return;
    }
    if (candidate.length > 2048) {
      setError("The URL exceeds the 2,048 character limit.");
      return;
    }

    setScanning(true);
    try {
      const prediction = await api("/api/v1/scan", "", {
        method: "POST",
        body: JSON.stringify({ url: candidate })
      });
      setResult(prediction);
      onApiStatus(true);
    } catch (scanError) {
      onApiStatus(Boolean(scanError.status));
      setError(scanError.message);
    } finally {
      setScanning(false);
    }
  }

  async function submitReport(event) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(event.currentTarget);
    setReporting(true);
    setError("");
    setReportMessage("");
    try {
      await api("/api/v1/reports/false-positive", "", {
        method: "POST",
        body: JSON.stringify({
          url: result.normalized_url,
          reported_verdict: result.verdict,
          user_reason: form.get("reason")
        })
      });
      onApiStatus(true);
      setReportMessage("Report submitted. Thank you for helping improve review quality.");
      setReportOpen(false);
      formElement.reset();
    } catch (reportError) {
      onApiStatus(Boolean(reportError.status));
      setError(reportError.message);
    } finally {
      setReporting(false);
    }
  }

  const reasons = result?.reasons || [];
  const contributions = result?.top_contributions || [];

  return (
    <>
      <PageHeader
        eyebrow="OFFLINE URL ANALYSIS"
        title="URL security scanner"
        description="Submit a URL for analysis. The service evaluates it offline and does not visit the destination."
      />
      <section className="panel scanner-form-panel">
        <form className="scanner-form" onSubmit={scan}>
          <label htmlFor="scan-url">Website URL</label>
          <div className="scanner-input-row">
            <input
              id="scan-url"
              name="url"
              type="text"
              inputMode="url"
              autoComplete="url"
              maxLength={2048}
              placeholder="https://example.com"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
            />
            {url && <button className="button secondary" type="button" onClick={() => { setUrl(""); setResult(null); setError(""); }}>Clear</button>}
            <button className="button primary" type="submit" disabled={scanning}>
              {scanning ? "Checking…" : "Scan URL"}
            </button>
          </div>
          <p className="fine-print">Only the submitted URL is sent to the configured Phishing Guard API. The destination website is not fetched.</p>
        </form>
      </section>

      {error && <div className="alert error-alert" role="alert"><strong>Scan unavailable</strong><span>{error}</span></div>}
      {reportMessage && <div className="alert success-alert" role="status">{reportMessage}</div>}
      {scanning && <div className="loading-bar" role="status" aria-label="Scan in progress"><span /></div>}

      {result && (
        <div className="scanner-results">
          <section className="panel scanner-result-card">
            <div className="scanner-result-heading">
              <div>
                <p className="kicker">SCAN RESULT</p>
                <h2>{result.verdict === "phishing" ? "This website may be trying to steal your information." : result.verdict === "suspicious" ? "Use caution before sharing information with this website." : "No phishing indicators were found in this scan."}</h2>
                <p className="muted">{result.hostname}</p>
              </div>
              <Verdict value={result.verdict} />
            </div>
            <div className="scanner-metrics">
              <div><span>Risk score</span><Score value={result.risk_score} /></div>
              <div><span>Model confidence</span><strong>{percentage(result.confidence)}</strong></div>
              <div><span>Model version</span><strong>{result.model_version || "Not reported"}</strong></div>
              <div><span>Decision source</span><strong>{(result.decision_source || "Not reported").replaceAll("_", " ")}</strong></div>
            </div>
            {result.override_reason && <p className="scan-override-reason">Policy override: {result.override_reason}</p>}
            <div className="scanner-actions">
              <button className="button secondary" type="button" onClick={() => { setResult(null); setError(""); setReportMessage(""); }}>Clear result</button>
              <button className="text-button" type="button" onClick={() => setReportOpen((open) => !open)}>Report an incorrect result</button>
            </div>
            {reportOpen && (
              <form className="report-submit-form" onSubmit={submitReport}>
                <label htmlFor="report-reason">Why do you think this result is incorrect?</label>
                <textarea id="report-reason" name="reason" minLength={3} maxLength={1000} required placeholder="Add context for the security team" />
                <button className="button primary" type="submit" disabled={reporting}>{reporting ? "Submitting…" : "Submit report"}</button>
              </form>
            )}
          </section>

          <section className="panel scanner-explanation">
            <div className="panel-heading"><div><h2>Why it was flagged</h2><p>Explanations returned by the model for this URL</p></div></div>
            {reasons.length ? (
              <ul className="explanation-list">
                {reasons.map((item, index) => (
                  <li key={`${item.feature}-${index}`} className={item.direction === "increases_risk" ? "risk-increase" : item.direction === "reduces_risk" ? "risk-reduction" : ""}>
                    <span className="explanation-marker" aria-hidden="true" />
                    <div><strong>{item.feature.replaceAll("_", " ")}</strong><p>{item.explanation}</p></div>
                  </li>
                ))}
              </ul>
            ) : <div className="empty-state"><p>No explanation details were returned for this result.</p></div>}
            {contributions.length > 0 && (
              <details className="contribution-details">
                <summary>Feature contributions</summary>
                <div className="table-scroll"><table><thead><tr><th>Feature</th><th>Value</th><th>Risk contribution</th></tr></thead><tbody>
                  {contributions.map((item) => <tr key={item.feature}><td>{item.feature.replaceAll("_", " ")}</td><td>{item.value}</td><td>{item.contribution}</td></tr>)}
                </tbody></table></div>
              </details>
            )}
          </section>
          {result.features && Object.keys(result.features).length > 0 && (
            <section className="panel scanner-domain-panel">
              <div className="panel-heading"><div><h2>Domain and URL signals</h2><p>Feature values returned with this prediction</p></div></div>
              <div className="feature-grid">{Object.entries(result.features).map(([feature, value]) => (
                <div className="feature-item" key={feature}><span>{feature.replaceAll("_", " ")}</span><strong>{value}</strong></div>
              ))}</div>
            </section>
          )}
        </div>
      )}
    </>
  );
}
