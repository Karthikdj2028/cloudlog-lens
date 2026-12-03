import React, { useCallback, useEffect, useMemo, useState } from 'react';
import ReactDOM from 'react-dom/client';
import './styles.css';

const API = '/api/v1';

type Job = {
  job_id: string;
  source_name: string;
  status: string;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  input_records: number;
  parsed_events: number;
  issue_count: number;
  finding_count: number;
  error_code: string | null;
};

type Finding = {
  finding_id: string;
  job_id: string;
  rule_id: string;
  rule_version: string;
  title: string;
  description: string;
  severity: string;
  subject: string;
  window_start: string | null;
  window_end: string | null;
  threshold: number;
  observed_value: number;
  evidence: { event_id: string; timestamp: string | null }[];
};

type Event = {
  event_id: string;
  timestamp: string | null;
  event_type: string;
  severity: string;
  source_name: string;
  source_format: string;
  host: string | null;
  client_ip: string | null;
  user: string | null;
  http_method: string | null;
  http_target: string | null;
  http_status: number | null;
  auth_outcome: string | null;
};

type Summary = {
  total_jobs: number;
  total_events: number;
  total_findings: number;
  completed_jobs: number;
  severity_breakdown: Record<string, number>;
  recent_jobs: Job[];
};

type Section = 'overview' | 'jobs' | 'findings' | 'events';

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, options);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.detail || `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}

function formatDate(value: string | null) {
  if (!value) return '—';
  return new Date(value).toLocaleString();
}

function shortId(value: string) {
  return value ? value.slice(0, 8) : '—';
}

function Icon({ name }: { name: string }) {
  const icons: Record<string, string> = {
    overview: '◫',
    jobs: '▤',
    findings: '⌁',
    events: '≋',
    upload: '↑',
    shield: '⬡',
    activity: '⌁',
    clock: '◷',
    check: '✓',
    search: '⌕',
    refresh: '↻',
    database: '▦',
    server: '▣',
  };
  return <span className="icon" aria-hidden="true">{icons[name] || '·'}</span>;
}

function Status({ value }: { value: string }) {
  const normalized = value.toLowerCase();
  return (
    <span className={`status status-${normalized}`}>
      <span className="status-dot" />
      {value}
    </span>
  );
}

function Severity({ value }: { value: string }) {
  return <span className={`severity severity-${value.toLowerCase()}`}>{value}</span>;
}

function App() {
  const [section, setSection] = useState<Section>('overview');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [selectedJob, setSelectedJob] = useState('');
  const [health, setHealth] = useState('checking');
  const [uploading, setUploading] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState('apache');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const refresh = useCallback(async () => {
    try {
      const [nextSummary, nextJobs, nextFindings] = await Promise.all([
        api<Summary>('/dashboard/summary'),
        api<{ items: Job[] }>('/jobs?limit=100'),
        api<{ items: Finding[] }>('/findings?limit=200'),
      ]);
      setSummary(nextSummary);
      setJobs(nextJobs.items);
      setFindings(nextFindings.items);
      setHealth('online');
      setError('');
    } catch (err) {
      setHealth('offline');
      setError(err instanceof Error ? err.message : 'Unable to connect to API');
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 3000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (!selectedJob) {
      setEvents([]);
      return;
    }
    let active = true;
    Promise.all([
      api<{ items: Event[] }>(`/jobs/${selectedJob}/events?limit=200`),
      api<{ items: Finding[] }>(`/jobs/${selectedJob}/findings?limit=200`),
    ])
      .then(([eventResult, findingResult]) => {
        if (active) {
          setEvents(eventResult.items);
          setFindings((current) => {
            const others = current.filter((item) => item.job_id !== selectedJob);
            return [...findingResult.items, ...others];
          });
        }
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Could not load job details');
      });
    return () => { active = false; };
  }, [selectedJob]);

  async function handleUpload(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) {
      setError('Choose a log file before starting an analysis.');
      return;
    }
    setUploading(true);
    setError('');
    setMessage('');
    try {
      const body = new FormData();
      body.append('file', file);
      const result = await api<{ job_id: string; status: string; filename: string }>(
        `/jobs/upload?format=${format}`,
        { method: 'POST', body },
      );
      setSelectedJob(result.job_id);
      setSection('jobs');
      setMessage(`Analysis queued successfully for ${result.filename}. Job ${shortId(result.job_id)}.`);
      setFile(null);
      const input = document.getElementById('log-file') as HTMLInputElement | null;
      if (input) input.value = '';
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  }

  const visibleFindings = useMemo(() => findings.filter((item) => {
    const matchesSeverity = filter === 'all' || item.severity.toLowerCase() === filter;
    const text = `${item.title} ${item.description} ${item.subject} ${item.rule_id}`.toLowerCase();
    return matchesSeverity && text.includes(search.toLowerCase());
  }), [findings, filter, search]);

  const visibleEvents = useMemo(() => events.filter((item) => {
    const text = `${item.event_type} ${item.client_ip || ''} ${item.http_target || ''} ${item.user || ''}`.toLowerCase();
    return text.includes(search.toLowerCase());
  }), [events, search]);

  const selected = jobs.find((job) => job.job_id === selectedJob);
  const severityEntries = Object.entries(summary?.severity_breakdown || {});
  const severityTotal = severityEntries.reduce((total, [, count]) => total + count, 0);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Icon name="shield" /></div>
          <div>
            <div className="brand-name">CLOUDLOG<span> LENS</span></div>
            <div className="brand-caption">LOG INTELLIGENCE PLATFORM</div>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>
        <nav className="navigation">
          {([
            ['overview', 'Overview'],
            ['jobs', 'Analysis jobs'],
            ['findings', 'Findings'],
            ['events', 'Event explorer'],
          ] as [Section, string][]).map(([key, label]) => (
            <button
              className={`nav-item ${section === key ? 'active' : ''}`}
              key={key}
              onClick={() => setSection(key)}
            >
              <Icon name={key} />
              <span>{label}</span>
              {key === 'findings' && findings.length > 0 && <span className="nav-count">{findings.length}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="privacy-card">
            <div className="privacy-icon"><Icon name="shield" /></div>
            <div className="privacy-title">Private by design</div>
            <p>Your log data is processed locally. No automatic cloud uploads.</p>
            <div className="privacy-status"><span /> LOCAL PROCESSING</div>
          </div>
          <div className="sidebar-version">
            <span>CloudLog Lens</span>
            <span>v0.1.0 · M5 MVP</span>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> <strong>{section === 'overview' ? 'Overview' : section === 'jobs' ? 'Analysis jobs' : section === 'findings' ? 'Findings' : 'Event explorer'}</strong></div>
          <div className="topbar-right">
            <div className={`connection ${health}`}>
              <span className="connection-dot" />
              API {health === 'online' ? 'CONNECTED' : health === 'offline' ? 'OFFLINE' : 'CONNECTING'}
            </div>
            <button className="icon-button" onClick={() => void refresh()} title="Refresh dashboard"><Icon name="refresh" /></button>
            <div className="avatar">CL</div>
          </div>
        </header>

        <div className="page-content">
          {error && <div className="alert alert-error"><strong>Notice</strong> {error}<button onClick={() => setError('')}>×</button></div>}
          {message && <div className="alert alert-success"><strong>Success</strong> {message}<button onClick={() => setMessage('')}>×</button></div>}

          {section === 'overview' && (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">SECURITY OPERATIONS CENTER</div>
                  <h1>Overview</h1>
                  <p>Monitor log ingestion, analysis activity and security signals.</p>
                </div>
                <button className="primary-button" onClick={() => document.getElementById('upload-panel')?.scrollIntoView({ behavior: 'smooth' })}>
                  <Icon name="upload" /> Import logs
                </button>
              </div>

              <div className="metric-grid">
                <Metric label="Total log events" value={summary?.total_events} icon="≋" tone="blue" detail="Persisted canonical events" />
                <Metric label="Security findings" value={summary?.total_findings} icon="⬡" tone="purple" detail="Detection results recorded" />
                <Metric label="Analysis jobs" value={summary?.total_jobs} icon="▤" tone="cyan" detail="All submitted jobs" />
                <Metric label="Completed jobs" value={summary?.completed_jobs} icon="✓" tone="green" detail="Successfully processed" />
              </div>

              <div className="content-grid">
                <section className="panel upload-panel" id="upload-panel">
                  <div className="panel-heading">
                    <div>
                      <div className="eyebrow">INGESTION</div>
                      <h2>Import log data</h2>
                      <p>Upload a supported log file for local analysis.</p>
                    </div>
                    <div className="panel-icon"><Icon name="upload" /></div>
                  </div>
                  <form onSubmit={handleUpload}>
                    <label className="drop-zone" htmlFor="log-file">
                      <div className="upload-symbol"><Icon name="upload" /></div>
                      <strong>{file ? file.name : 'Choose a log file'}</strong>
                      <span>{file ? `${(file.size / 1024 / 1024).toFixed(2)} MB · Ready to upload` : 'Select a file from your computer'}</span>
                      <span className="browse-label">BROWSE FILES</span>
                      <input id="log-file" type="file" accept=".log,.txt,.json,.jsonl,.ndjson" onChange={(event) => setFile(event.target.files?.[0] || null)} />
                    </label>
                    <div className="form-row">
                      <label className="field-label" htmlFor="format">LOG FORMAT</label>
                      <select id="format" value={format} onChange={(event) => setFormat(event.target.value)}>
                        <option value="apache">Apache Combined Access</option>
                        <option value="nginx">Nginx Combined Access</option>
                        <option value="jsonl">JSON Lines (JSONL)</option>
                      </select>
                    </div>
                    <div className="upload-footer">
                      <span>Maximum upload: 100 MB</span>
                      <button className="primary-button" disabled={!file || uploading}>
                        {uploading ? <><span className="spinner" /> Uploading…</> : <><Icon name="activity" /> Start analysis</>}
                      </button>
                    </div>
                  </form>
                </section>

                <section className="panel severity-panel">
                  <div className="panel-heading">
                    <div>
                      <div className="eyebrow">DETECTION ENGINE</div>
                      <h2>Finding severity</h2>
                      <p>Distribution of persisted findings.</p>
                    </div>
                    <div className="panel-icon purple"><Icon name="shield" /></div>
                  </div>
                  {severityTotal === 0 ? (
                    <EmptyState icon="⬡" title="No findings yet" detail="Findings will appear here after log analysis." />
                  ) : (
                    <div className="severity-chart">
                      <div className="severity-total"><strong>{severityTotal}</strong><span>Total findings</span></div>
                      <div className="severity-bars">
                        {['critical', 'high', 'medium', 'low', 'info'].map((level) => {
                          const count = summary?.severity_breakdown[level] || 0;
                          return <div className="severity-row" key={level}>
                            <span>{level}</span>
                            <div className="bar-track"><div className={`bar-fill ${level}`} style={{ width: `${(count / severityTotal) * 100}%` }} /></div>
                            <strong>{count}</strong>
                          </div>;
                        })}
                      </div>
                    </div>
                  )}
                  <div className="panel-footnote"><span className="footnote-dot" /> Based on saved analysis results</div>
                </section>
              </div>

              <section className="panel jobs-panel">
                <div className="panel-heading horizontal">
                  <div>
                    <div className="eyebrow">ACTIVITY</div>
                    <h2>Recent analysis jobs</h2>
                    <p>Latest log processing activity from this workspace.</p>
                  </div>
                  <button className="text-button" onClick={() => setSection('jobs')}>View all jobs →</button>
                </div>
                <JobsTable jobs={summary?.recent_jobs || []} onSelect={(id) => { setSelectedJob(id); setSection('jobs'); }} />
              </section>
            </>
          )}

          {section === 'jobs' && (
            <>
              <div className="page-heading">
                <div><div className="eyebrow">PROCESSING HISTORY</div><h1>Analysis jobs</h1><p>Track ingestion and investigation runs.</p></div>
                <button className="secondary-button" onClick={() => setSection('overview')}>+ New analysis</button>
              </div>
              {selected && <section className="panel selected-job">
                <div className="panel-heading horizontal">
                  <div><div className="eyebrow">SELECTED INVESTIGATION</div><h2>{selected.source_name}</h2><p>Job ID: {selected.job_id}</p></div>
                  <Status value={selected.status} />
                </div>
                <div className="job-stats">
                  <MiniStat label="Input records" value={selected.input_records} />
                  <MiniStat label="Parsed events" value={selected.parsed_events} />
                  <MiniStat label="Findings" value={selected.finding_count} />
                  <MiniStat label="Skipped / issues" value={selected.issue_count} />
                </div>
                <div className="job-dates"><span>Created: {formatDate(selected.created_at)}</span><span>Finished: {formatDate(selected.finished_at)}</span></div>
                <div className="detail-actions">
                  <button className="secondary-button" onClick={() => setSection('events')}>Explore events</button>
                  <button className="secondary-button" onClick={() => setSection('findings')}>View findings</button>
                </div>
              </section>}
              <section className="panel">
                <div className="panel-heading horizontal"><div><h2>All jobs</h2><p>{jobs.length} recorded jobs</p></div><button className="icon-button" onClick={() => void refresh()}><Icon name="refresh" /></button></div>
                <JobsTable jobs={jobs} onSelect={(id) => setSelectedJob(id)} />
              </section>
            </>
          )}

          {section === 'findings' && (
            <>
              <div className="page-heading"><div><div className="eyebrow">THREAT INVESTIGATION</div><h1>Security findings</h1><p>Review explainable detection signals and their evidence.</p></div><div className="result-count">{visibleFindings.length} RESULTS</div></div>
              <section className="panel">
                <div className="toolbar">
                  <div className="search-box"><Icon name="search" /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search findings, rules or subjects…" /></div>
                  <select value={filter} onChange={(event) => setFilter(event.target.value)} aria-label="Filter by severity">
                    <option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option>
                  </select>
                </div>
                {visibleFindings.length === 0 ? <EmptyState icon="⬡" title="No matching findings" detail={findings.length ? 'Try changing your search or severity filter.' : 'Import logs and run an analysis to discover security signals.'} /> : (
                  <div className="finding-list">
                    {visibleFindings.map((finding) => <article className="finding-card" key={`${finding.job_id}:${finding.finding_id}`}>
                      <div className="finding-top"><Severity value={finding.severity} /><span className="rule-id">{finding.rule_id} · v{finding.rule_version}</span><span className="finding-date">{formatDate(finding.window_start)}</span></div>
                      <h3>{finding.title}</h3><p>{finding.description}</p>
                      <div className="finding-meta"><span>Subject <strong>{finding.subject}</strong></span><span>Threshold <strong>{finding.threshold}</strong></span><span>Observed <strong>{finding.observed_value}</strong></span><span>Evidence <strong>{finding.evidence.length} events</strong></span></div>
                      <button className="text-button" onClick={() => { setSelectedJob(finding.job_id); setSection('jobs'); }}>Open analysis job →</button>
                    </article>)}
                  </div>
                )}
              </section>
            </>
          )}

          {section === 'events' && (
            <>
              <div className="page-heading"><div><div className="eyebrow">CANONICAL EVENT STORE</div><h1>Event explorer</h1><p>Inspect normalized log events from an analysis job.</p></div></div>
              <section className="panel">
                <div className="toolbar">
                  <select value={selectedJob} onChange={(event) => setSelectedJob(event.target.value)} aria-label="Choose analysis job">
                    <option value="">Select an analysis job</option>
                    {jobs.map((job) => <option value={job.job_id} key={job.job_id}>{job.source_name} · {shortId(job.job_id)}</option>)}
                  </select>
                  <div className="search-box"><Icon name="search" /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search IP, user, URL or event…" /></div>
                </div>
                {!selectedJob ? <EmptyState icon="≋" title="Choose an analysis job" detail="Select a job to inspect its persisted events." /> : visibleEvents.length === 0 ? <EmptyState icon="≋" title="No events found" detail="This job has no matching persisted events." /> : (
                  <div className="table-wrap"><table><thead><tr><th>TIME</th><th>TYPE</th><th>CLIENT IP</th><th>USER</th><th>REQUEST</th><th>STATUS</th></tr></thead><tbody>
                    {visibleEvents.map((item) => <tr key={item.event_id}><td>{formatDate(item.timestamp)}</td><td>{item.event_type}</td><td className="mono">{item.client_ip || '—'}</td><td>{item.user || '—'}</td><td className="request-cell">{item.http_method ? `${item.http_method} ` : ''}{item.http_target || '—'}</td><td>{item.http_status ?? item.auth_outcome ?? '—'}</td></tr>)}
                  </tbody></table></div>
                )}
                {selectedJob && <div className="panel-footnote">{visibleEvents.length} events displayed · Maximum 200 loaded</div>}
              </section>
            </>
          )}

          <footer className="page-footer">
            <span>CloudLog Lens · Local-first log intelligence</span>
            <span><span className="footer-dot" /> Data stays on this machine</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function Metric({ label, value, icon, tone, detail }: { label: string; value?: number; icon: string; tone: string; detail: string }) {
  return <div className="metric-card">
    <div className={`metric-icon ${tone}`}>{icon}</div>
    <div className="metric-label">{label}</div>
    <div className="metric-value">{value ?? '—'}</div>
    <div className="metric-detail">{detail}</div>
  </div>;
}

function MiniStat({ label, value }: { label: string; value: number }) {
  return <div className="mini-stat"><span>{label}</span><strong>{value}</strong></div>;
}

function EmptyState({ icon, title, detail }: { icon: string; title: string; detail: string }) {
  return <div className="empty-state"><div className="empty-icon">{icon}</div><strong>{title}</strong><p>{detail}</p></div>;
}

function JobsTable({ jobs, onSelect }: { jobs: Job[]; onSelect: (id: string) => void }) {
  if (!jobs.length) return <EmptyState icon="▤" title="No analysis jobs yet" detail="Import a log file to create your first investigation." />;
  return <div className="table-wrap"><table><thead><tr><th>SOURCE</th><th>STATUS</th><th>EVENTS</th><th>FINDINGS</th><th>CREATED</th><th></th></tr></thead><tbody>
    {jobs.map((job) => <tr key={job.job_id} className="clickable-row" onClick={() => onSelect(job.job_id)}>
      <td><div className="source-cell"><span className="source-icon">▤</span><div><strong>{job.source_name}</strong><small>{shortId(job.job_id)}</small></div></div></td>
      <td><Status value={job.status} /></td><td>{job.parsed_events.toLocaleString()}</td><td>{job.finding_count.toLocaleString()}</td><td>{formatDate(job.created_at)}</td><td><span className="row-arrow">→</span></td>
    </tr>)}
  </tbody></table></div>;
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode><App /></React.StrictMode>,
);