import React, { useCallback, useEffect, useRef, useState } from 'react';
import axios from 'axios';
import './App.css';
import PrivacyNotice from './PrivacyNotice';
import IntelligenceGuide from './IntelligenceGuide';

const configuredApiUrl = process.env.REACT_APP_API_URL?.trim();
const API = (configuredApiUrl || '/api/v1').replace(/\/+$/, '');
// CRA embeds environment variables at build time. A production build without
// this value cannot reach the separate FastAPI service from Vercel's static host.
const API_CONFIG_MISSING = process.env.NODE_ENV === 'production' && !configuredApiUrl;
const PAGE_SIZE = 12;
const CACHE_PREFIX = 'vulnx-dashboard-cache-v1:';
const severityFor = (score) => {
  if (score == null) return 'Unknown';
  if (score >= 9) return 'Critical';
  if (score >= 7) return 'High';
  if (score >= 4) return 'Medium';
  return 'Low';
};
const prettyDate = (value) => value ? new Date(value).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—';

function App() {
  const [summary, setSummary] = useState(null);
  const [vulns, setVulns] = useState([]);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [lastCheckedAt, setLastCheckedAt] = useState(null);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState(null);
  const loadRequestId = useRef(0);
  const detailRequestId = useRef(0);
  const [installPrompt, setInstallPrompt] = useState(null);
  const [installHelp, setInstallHelp] = useState(false);
  const [privacyOpen, setPrivacyOpen] = useState(() => {
    try { return window.localStorage.getItem('vulnx-privacy-ack-v1') !== 'accepted'; }
    catch { return true; }
  });
  const [privacyFirstVisit, setPrivacyFirstVisit] = useState(() => {
    try { return window.localStorage.getItem('vulnx-privacy-ack-v1') !== 'accepted'; }
    catch { return true; }
  });
  const acknowledgePrivacy = () => {
    try { window.localStorage.setItem('vulnx-privacy-ack-v1', 'accepted'); } catch {}
    setPrivacyFirstVisit(false);
    setPrivacyOpen(false);
  };
  const [isOnline, setIsOnline] = useState(() => navigator.onLine);
  const [isInstalled, setIsInstalled] = useState(() => window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true);
  // The import runs server-side; the client never invents a percentage or claims completion.
  // Only show the ingestion-waiting state after a successful API response confirms an empty dataset.
  // Network/configuration errors must remain visible as API errors, not be mislabelled as feed delays.
  const waitingForFeed = Boolean(!loading && isOnline && !API_CONFIG_MISSING && summary && Number(summary.total || 0) === 0 && !error);

  useEffect(() => {
    const onInstallPrompt = (event) => {
      event.preventDefault();
      setInstallPrompt(event);
    };
    const onInstalled = () => {
      setIsInstalled(true);
      setInstallPrompt(null);
    };
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('beforeinstallprompt', onInstallPrompt);
    window.addEventListener('appinstalled', onInstalled);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('beforeinstallprompt', onInstallPrompt);
      window.removeEventListener('appinstalled', onInstalled);
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  const installApp = async () => {
    if (!installPrompt) {
      setInstallHelp(true);
      return;
    }
    await installPrompt.prompt();
    const result = await installPrompt.userChoice;
    if (result.outcome === 'accepted') setIsInstalled(true);
    setInstallPrompt(null);
  };

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  const load = useCallback(async () => {
    const requestId = ++loadRequestId.current;
    setLoading(true);
    setError('');
    try {
      if (API_CONFIG_MISSING) {
        setVulns([]);
        setTotal(0);
        setSummary(null);
        setError('Production API URL is not configured. Set REACT_APP_API_URL in Vercel to your public HTTPS VulnX API address ending in /api/v1, then redeploy.');
        return;
      }
      const params = { limit: PAGE_SIZE, offset: page * PAGE_SIZE };
      if (debouncedSearch) params.search = debouncedSearch;
      if (severity) params.severity = severity.toLowerCase();
      const [list, stats] = await Promise.all([
        axios.get(`${API}/vulns`, { params }), axios.get(`${API}/summary`),
      ]);
      if (requestId !== loadRequestId.current) return;
      setVulns(list.data.vulns || []);
      setTotal(list.data.total || 0);
      setSummary(stats.data);
      setLastCheckedAt(new Date());
      try {
        window.localStorage.setItem(`${CACHE_PREFIX}${API}:${debouncedSearch}:${severity}:${page}`, JSON.stringify({
          vulns: list.data.vulns || [],
          total: list.data.total || 0,
          summary: stats.data,
          savedAt: Date.now(),
        }));
      } catch {}
    } catch (e) {
      if (requestId !== loadRequestId.current) return;
      let restored = false;
      try {
        const cached = window.localStorage.getItem(`${CACHE_PREFIX}${API}:${debouncedSearch}:${severity}:${page}`);
        if (cached) {
          const saved = JSON.parse(cached);
          setVulns(Array.isArray(saved.vulns) ? saved.vulns : []);
          setTotal(Number(saved.total) || 0);
          if (saved.summary) setSummary(saved.summary);
          const savedAt = saved.savedAt ? new Date(saved.savedAt).toLocaleString() : 'an earlier session';
          setError(`API unavailable — showing saved vulnerability data from ${savedAt}.`);
          restored = true;
        }
      } catch {}
      if (!restored) setError(e.response?.data?.detail || 'Could not reach the VulnX API. Check the API deployment and try again.');
    } finally {
      if (requestId === loadRequestId.current) setLoading(false);
    }
  }, [page, debouncedSearch, severity]);

  useEffect(() => { if (!privacyOpen) load(); }, [load, privacyOpen]);
  useEffect(() => {
    // Do not schedule background API traffic until the privacy notice has been acknowledged.
    if (privacyOpen) return undefined;
    const refreshWhenVisible = () => {
      if (document.visibilityState === 'visible') load();
    };
    const timer = window.setInterval(load, waitingForFeed ? 30 * 1000 : 60 * 1000);
    document.addEventListener('visibilitychange', refreshWhenVisible);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', refreshWhenVisible);
    };
  }, [load, waitingForFeed, privacyOpen]);
  useEffect(() => { setPage(0); }, [search, severity]);

  const openDetails = async (cveId) => {
    const requestId = ++detailRequestId.current;
    try {
      const response = await axios.get(`${API}/vulns/${cveId}`);
      if (requestId !== detailRequestId.current) return;
      // Historical enrichment is optional: a missing/unmigrated history table
      // must not prevent users from opening the core vulnerability record.
      let epssHistory = null;
      try {
        const history = await axios.get(`${API}/vulns/${cveId}/epss-history`, {
          params: { days: 90 },
        });
        epssHistory = history.data;
      } catch {
        epssHistory = null;
      }
      // Shodan CVEDB enrichment is optional and must never block core CVE details.
      let shodan = null;
      try {
        const shodanResponse = await axios.get(`${API}/vulns/${cveId}/shodan`);
        shodan = shodanResponse.data;
      } catch {
        shodan = null;
      }
      if (requestId === detailRequestId.current) {
        setSelected({ ...response.data, epss_history: epssHistory, shodan });
      }
    } catch {
      if (requestId === detailRequestId.current) {
        setError('Could not load vulnerability details. Please try again.');
      }
    }
  };

  const closeDetails = () => {
    detailRequestId.current += 1;
    setSelected(null);
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="/" aria-label="VulnX home"><span className="brand-mark">V</span><span>vuln<span className="brand-accent">x</span></span></a>
        <div className="side-caption">WORKSPACE</div>
        <button className="nav-item active"><span className="nav-icon">◫</span> Overview</button>
        <button className="nav-item" onClick={() => document.getElementById('vulnerability-table')?.scrollIntoView({ behavior: 'smooth' })}><span className="nav-icon">⌕</span> Vulnerabilities</button>
        <button className="nav-item" onClick={() => { setPrivacyFirstVisit(false); setPrivacyOpen(true); }}><span className="nav-icon">◇</span> Privacy &amp; security</button>
        <div className="sidebar-bottom"><div className="live-dot" /> NVD feed monitor <span className="online">AUTO</span></div>
      </aside>

      <main className="main-content">
        <header className="topbar"><div className="breadcrumb">Workspace <span>/</span> <strong>Overview</strong></div><div className="topbar-actions">{!isInstalled && <button className="install-button" onClick={installApp}>⬇ <span>Install app</span></button>}<button className="refresh-button" onClick={load} disabled={loading}><span className={loading ? 'refresh-spin' : ''}>↻</span> Refresh data</button></div></header>
        <div className="content-wrap">
          {!isOnline && <div className="offline-banner" role="status"><span className="offline-indicator" /> Offline mode · showing saved feed data where available</div>}
          <section className="page-heading"><div><div className="eyebrow">THREAT INTELLIGENCE</div><h1>Vulnerability overview</h1><p>Track, search, and prioritize vulnerabilities from the NVD.</p><p>Last checked {lastCheckedAt ? lastCheckedAt.toLocaleTimeString() : "not yet"} · Automatic refresh every 60 seconds.</p></div><div className={`feed-status ${waitingForFeed ? 'feed-status-waiting' : ''}`}><span className={waitingForFeed ? 'wait-dot' : 'live-dot'} /> {waitingForFeed ? 'Feed data pending' : error ? 'API unavailable' : loading ? 'Checking API…' : 'Feed operational'}</div></section>
          <IntelligenceGuide />

          {waitingForFeed && <section className="import-panel" aria-live="polite"><div className="import-orbit"><span className="import-orbit-core">NVD</span></div><div className="import-copy"><div className="import-kicker"><span className="wait-dot" /> DATA INGESTION</div><h2>Vulnerability data is not available yet</h2><p>The dashboard stays usable while VulnX waits for its data API. It will check again automatically and populate when records become available. This status reflects API availability, not exact NVD import progress.</p><div className="import-progress"><span /></div><div className="import-foot"><span><span className="loader" /> Waiting for the API</span><span>Auto-check every 30 seconds</span></div></div><button className="import-retry" onClick={load} disabled={loading}>{loading ? 'Checking…' : 'Check now ↻'}</button></section>}

          <section className="stats-grid" aria-label="Vulnerability statistics">
            <Stat label="Tracked vulnerabilities" value={summary?.total} icon="◈" tone="blue" note="Across ingested NVD records" />
            <Stat label="Critical severity" value={summary?.critical} icon="⌁" tone="red" note="CVSS score 9.0 – 10.0" />
            <Stat label="High severity" value={summary?.high} icon="⌁" tone="amber" note="CVSS score 7.0 – 8.9" />
            <Stat label="Latest publication" value={summary?.latest_published ? prettyDate(summary.latest_published) : '—'} icon="◷" tone="green" note="Most recent CVE in your feed" />
          </section>
          <section className="intel-overview" aria-label="Threat intelligence coverage">
            <div className="intel-overview-heading">
              <div>
                <div className="eyebrow">WHAT THE THREAT DATA TELLS US</div>
                <h2>How much do we know about these vulnerabilities?</h2>
                <p>VulnX compares the vulnerabilities in your feed with two public security sources.</p>
              </div>
              <span className="intel-source-label">CISA KEV · FIRST EPSS</span>
            </div>
            <div className="intel-story" aria-live="polite">
              {summary == null ? (
                <p>We haven't been able to load the threat intelligence figures yet. Try refreshing when the API is available.</p>
              ) : (
                <p>
                  {summary.total == null ? 'Your vulnerability feed is still being counted.' : `We're looking across ${Number(summary.total).toLocaleString()} vulnerability records. `}
                  {summary.kev_count == null
                    ? 'We do not yet have a confirmed CISA KEV match count.'
                    : summary.kev_count > 0
                      ? `CISA lists ${Number(summary.kev_count).toLocaleString()} of these in its Known Exploited Vulnerabilities catalogue — these deserve prompt review.`
                      : 'There are currently no CISA KEV matches recorded in this dataset.'}
                  {' '}
                  {summary.epss_high_count == null
                    ? 'EPSS estimates are not available yet.'
                    : summary.epss_high_count > 0
                      ? `FIRST EPSS flags ${Number(summary.epss_high_count).toLocaleString()} records with an estimated exploitation probability of 10% or higher over the next 30 days.`
                      : 'No records currently meet VulnX’s elevated EPSS threshold of 10%.'}
                </p>
              )}
            </div>
            <div className="intel-metrics">
              <div>
                <span className="intel-metric-label">Listed as exploited</span>
                <strong>{summary?.kev_count == null ? '—' : Number(summary.kev_count).toLocaleString()}</strong>
                <small>{summary?.kev_count > 0 ? 'Found in CISA’s KEV catalogue' : 'CISA catalogue matches in stored data'}</small>
              </div>
              <div>
                <span className="intel-metric-label">Higher EPSS estimates</span>
                <strong>{summary?.epss_high_count == null ? '—' : Number(summary.epss_high_count).toLocaleString()}</strong>
                <small>Estimated exploitation chance of 10% or more</small>
              </div>
              <div>
                <span className="intel-metric-label">Records with EPSS data</span>
                <strong>{summary?.epss_coverage == null || !summary?.total ? '—' : Math.round((summary.epss_coverage / summary.total) * 100) + '%'}</strong>
                <small>{summary?.epss_coverage == null ? 'Not available yet' : `${Number(summary.epss_coverage).toLocaleString()} of ${Number(summary.total).toLocaleString()} records`}</small>
              </div>
            </div>
            <p className="intel-disclaimer">A KEV match means CISA has listed the vulnerability as exploited. EPSS is an estimate, not proof of an attack. Latest EPSS score date: {summary?.epss_score_date ? prettyDate(summary.epss_score_date) : "not yet available"}{summary?.epss_model_version ? ` · model ${summary.epss_model_version}` : ""}. VulnX retains up to 90 days of daily snapshots from successful feed dates. Missing history means no snapshot was collected, not that the risk was zero.</p>
          </section>

          <section className="table-card" id="vulnerability-table">
            <div className="table-heading"><div><h2>Vulnerabilities</h2><p>Newest published vulnerabilities first, with CVSS, EPSS and CISA KEV context.</p></div><div className="record-count">{total.toLocaleString()} records</div></div>
            <div className="filters"><label className="search-box"><span>⌕</span><input aria-label="Search vulnerabilities" placeholder="Search CVE or description..." value={search} onChange={(e) => setSearch(e.target.value)} /><kbd>/</kbd></label><label className="select-wrap"><span className="sr-only">Filter by severity</span><select value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Unknown</option></select></label></div>
            {error && !waitingForFeed && <div className="error-banner" role="alert"><span>!</span>{error}<button onClick={load}>Retry</button></div>}
            <div className="table-scroll"><table><thead><tr><th>VULNERABILITY</th><th>SEVERITY</th><th>CVSS V3</th><th>THREAT INTEL</th><th>PUBLISHED ↓</th><th>PRIORITY</th><th /></tr></thead>
              <tbody>{loading ? <tr><td colSpan="7" className="state-cell"><span className="loader" />Loading vulnerability data…</td></tr> : vulns.length === 0 ? <tr><td colSpan="7" className="state-cell">{waitingForFeed ? 'The feed will appear here when the API is ready.' : error ? 'Data is unavailable.' : 'No vulnerabilities match these filters.'}</td></tr> : vulns.map((v) => <tr key={v.cve_id} onClick={() => openDetails(v.cve_id)} className="data-row"><td><div className="cve-id">{v.cve_id}</div><div className="cve-title">{v.title || 'NVD vulnerability record'}</div></td><td><span className={`severity severity-${severityFor(v.cvss_v3).toLowerCase()}`}><i />{severityFor(v.cvss_v3)}</span></td><td><span className="cvss-value">{v.cvss_v3 == null ? '—' : Number(v.cvss_v3).toFixed(1)}</span><span className="cvss-max"> / 10</span></td><td><div className="intel-cell">{v.is_kev && <span className="kev-pill">CISA KEV</span>}{v.epss_probability != null && <span className="epss-value">EPSS {(Number(v.epss_probability) * 100).toFixed(1)}%</span>}{!v.is_kev && v.epss_probability == null && <span className="intel-empty">Not enriched</span>}</div></td><td className="date-cell">{prettyDate(v.published_date)}</td><td><div className="priority"><div className="priority-track"><span style={{ width: `${v.priority_score == null ? (v.score || 0) * 100 : v.priority_score}%` }} /></div><span>{v.priority_score == null ? '—' : Math.round(v.priority_score)}</span></div></td><td className="arrow-cell">↗</td></tr>)}</tbody>
            </table></div>
            <div className="pagination"><span>Showing {total ? page * PAGE_SIZE + 1 : 0}–{Math.min((page + 1) * PAGE_SIZE, total)} of {total.toLocaleString()}</span><div><button aria-label="Previous page" disabled={page === 0 || loading} onClick={() => setPage((p) => p - 1)}>←</button><span>Page {page + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}</span><button aria-label="Next page" disabled={(page + 1) * PAGE_SIZE >= total || loading} onClick={() => setPage((p) => p + 1)}>→</button></div></div>
          </section>
          <footer className="page-footer"><span>VulnX <span className="footer-sep">·</span> Vulnerability intelligence</span><span>Priority is an explainable triage heuristic, not a breach probability or ML prediction.</span></footer>
        </div>
      </main>

      {selected && <div className="modal-backdrop" role="presentation" onClick={closeDetails}><section className="detail-modal" role="dialog" aria-modal="true" aria-labelledby="detail-title" onClick={(e) => e.stopPropagation()}><button className="modal-close" aria-label="Close details" onClick={() => setSelected(null)}>×</button><div className="eyebrow">VULNERABILITY DETAILS</div><h2 id="detail-title">{selected.cve_id}</h2><div className="detail-meta"><span className={`severity severity-${severityFor(selected.cvss_v3).toLowerCase()}`}><i />{severityFor(selected.cvss_v3)}</span><span>CVSS v3 <strong>{selected.cvss_v3 == null ? 'N/A' : Number(selected.cvss_v3).toFixed(1)}</strong></span><span>Published <strong>{prettyDate(selected.published_date)}</strong></span></div><h3>Exploitation intelligence</h3><div className="detail-intel"><span>{selected.is_kev ? 'Listed in CISA Known Exploited Vulnerabilities' : 'No CISA KEV match in the latest sync'}</span><span>EPSS probability: <strong>{selected.epss_probability == null ? 'Unavailable' : (Number(selected.epss_probability) * 100).toFixed(2) + '%'}</strong></span><span>EPSS percentile: <strong>{selected.epss_percentile == null ? 'Unavailable' : (Number(selected.epss_percentile) * 100).toFixed(1) + '%'}</strong></span><span>VulnX priority score: <strong>{selected.priority_score == null ? 'Unavailable' : selected.priority_score + ' / 100'}</strong></span>{selected.kev_required_action && <span>CISA action: {selected.kev_required_action}</span>}{selected.epss_score_date && <span>EPSS score date: <strong>{prettyDate(selected.epss_score_date)}</strong></span>}{selected.epss_model_version && <span>EPSS model: <strong>{selected.epss_model_version}</strong></span>}{selected.kev_due_date && <span>CISA due date: {prettyDate(selected.kev_due_date)}</span>}</div><h3>EPSS trend · up to 90 days</h3><div className="detail-intel">{selected.epss_history?.history?.length ? selected.epss_history.history.map((point) => <span key={point.score_date}>{prettyDate(point.score_date)} · <strong>{(Number(point.epss_probability) * 100).toFixed(2)}%</strong> estimated likelihood · percentile {(Number(point.epss_percentile) * 100).toFixed(1)}%{point.change_from_previous == null ? "" : ` · change ${point.change_from_previous >= 0 ? "+" : ""}${(point.change_from_previous * 100).toFixed(2)} percentage points`}</span>) : <span>No historical daily snapshots are available yet. History accumulates from successful daily syncs; VulnX does not invent earlier scores.</span>}<small>{selected.epss_history?.note || "EPSS estimates exploitation likelihood over the next 30 days, not impact or proof of an attack."}</small></div><h3>Shodan CVE enrichment</h3><div className="detail-intel">{selected.shodan ? <><span>{selected.shodan.summary || 'Shodan CVEDB has no summary for this record.'}</span><span>Shodan CVSS: <strong>{selected.shodan.cvss == null ? 'Unavailable' : selected.shodan.cvss + (selected.shodan.cvss_version ? ` (v${selected.shodan.cvss_version})` : '')}</strong></span><span>Shodan EPSS: <strong>{selected.shodan.epss == null ? 'Unavailable' : (Number(selected.shodan.epss) * 100).toFixed(2) + '%'}</strong></span><span>Shodan KEV flag: <strong>{selected.shodan.kev == null ? 'Unavailable' : selected.shodan.kev ? 'Yes' : 'No'}</strong></span><span>Published: <strong>{selected.shodan.published_time || 'Unavailable'}</strong></span><span>Retrieved: <strong>{selected.shodan.fetched_at ? prettyDate(selected.shodan.fetched_at) : 'Unknown'}</strong></span><a className="nvd-link" href={selected.shodan.source_url} target="_blank" rel="noreferrer">View Shodan CVEDB record ↗</a></> : <span>Shodan CVEDB enrichment is not currently available for this CVE. This does not affect NVD, CISA KEV or FIRST EPSS data.</span>}<small>Independent third-party metadata. Shodan CVSS, EPSS and KEV fields are shown as supplied and do not alter VulnX's priority score.</small></div><h3>Description</h3><p className="detail-description">{selected.description}</p><a className="nvd-link" href={`https://nvd.nist.gov/vuln/detail/${selected.cve_id}`} target="_blank" rel="noreferrer">View official NVD record <span>↗</span></a></section></div>}
      {installHelp && <div className="modal-backdrop" role="presentation" onClick={() => setInstallHelp(false)}><section className="detail-modal install-guide" role="dialog" aria-modal="true" aria-labelledby="install-title" onClick={(e) => e.stopPropagation()}><button className="modal-close" aria-label="Close install instructions" onClick={() => setInstallHelp(false)}>×</button><div className="eyebrow">VULNX FOR MOBILE</div><h2 id="install-title">Add VulnX to your home screen</h2><p className="detail-description">Open your browser menu or Share menu, then choose <strong>Install app</strong> or <strong>Add to Home Screen</strong>. VulnX will open in its own window and keep the latest feed data available when you are offline.</p><button className="refresh-button" onClick={() => setInstallHelp(false)}>Got it</button></section></div>}
      {privacyOpen && <PrivacyNotice
        firstVisit={privacyFirstVisit}
        onAcknowledge={acknowledgePrivacy}
        onClose={() => setPrivacyOpen(false)}
      />}
    </div>
  );
}

function Stat({ label, value, icon, tone, note }) {
  return <article className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div className="stat-label">{label}</div><div className="stat-value">{value == null ? <span className="skeleton" /> : typeof value === 'number' ? value.toLocaleString() : value}</div><div className="stat-note">{note}</div></article>;
}

export default App;
