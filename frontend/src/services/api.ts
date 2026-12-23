import { invoke, isTauri } from '@tauri-apps/api/core';

export type LogFormat = 'apache' | 'nginx' | 'jsonl';

export type Job = {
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

export type FindingEvidence = {
  event_id: string;
  timestamp: string | null;
};

export type Finding = {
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
  evidence: FindingEvidence[];
};

export type Event = {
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

export type Summary = {
  total_jobs: number;
  total_events: number;
  total_findings: number;
  completed_jobs: number;
  severity_breakdown: Record<string, number>;
  recent_jobs: Job[];
};

export type PaginatedItems<T> = {
  items: T[];
  limit?: number;
  offset?: number;
};

export type UploadResponse = {
  job_id: string;
  status: string;
  filename: string;
};

export type RelativeApiPath = `/${string}`;

/**
 * Transport boundary separating React UI components from HTTP/IPC mechanics.
 *
 * Future desktop (Tauri v2) contract:
 * - A Rust-owned IPC transport will implement this interface via allowlisted
 *   Tauri commands without exposing the launch token or sidecar port to JS.
 * - Desktop uploads will avoid serializing large files into JSON arrays (e.g.,
 *   using native file selection or raw binary IPC) while Rust enforces the
 *   configured 100 MiB upload limit before streaming multipart to the sidecar.
 */
export interface ApiTransport {
  getJson<T>(path: RelativeApiPath): Promise<T>;
  uploadLog(file: File, format: LogFormat): Promise<UploadResponse>;
}

const BROWSER_API_BASE = (
  (import.meta as ImportMeta & { env: { VITE_API_BASE_URL?: string } }).env.VITE_API_BASE_URL?.trim() ||
  '/api/v1'
).replace(/\/+$/, '');

async function parseJsonResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { detail?: string } | null;
    throw new Error(body?.detail || `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}

export class BrowserFetchTransport implements ApiTransport {
  async getJson<T>(path: RelativeApiPath): Promise<T> {
    const response = await fetch(`${BROWSER_API_BASE}${path}`);
    return parseJsonResponse<T>(response);
  }

  async uploadLog(file: File, format: LogFormat): Promise<UploadResponse> {
    const body = new FormData();
    body.append('file', file);
    const response = await fetch(
      `${BROWSER_API_BASE}/jobs/upload?format=${encodeURIComponent(format)}`,
      { method: 'POST', body },
    );
    return parseJsonResponse<UploadResponse>(response);
  }
}

type IpcErrorPayload = {
  code?: string;
  message?: string;
};

function normalizeIpcError(err: unknown): Error {
  if (err instanceof Error) {
    return err;
  }
  if (typeof err === 'string' && err.trim().length > 0) {
    return new Error(err);
  }
  if (err && typeof err === 'object' && 'message' in err) {
    const msg = (err as IpcErrorPayload).message;
    if (typeof msg === 'string' && msg.trim().length > 0) {
      return new Error(msg);
    }
  }
  return new Error('Desktop backend request failed');
}

function parseOptionalInt(value: string | null): number | undefined {
  if (value === null) {
    return undefined;
  }
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export class TauriIpcTransport implements ApiTransport {
  async getJson<T>(path: RelativeApiPath): Promise<T> {
    const [pathname, query = ''] = path.split('?');
    const params = new URLSearchParams(query);
    const limit = parseOptionalInt(params.get('limit'));
    const offset = parseOptionalInt(params.get('offset'));

    try {
      if (pathname === '/dashboard/summary') {
        return await invoke<T>('get_dashboard_summary');
      }
      if (pathname === '/jobs') {
        return await invoke<T>('list_jobs', { limit });
      }
      if (pathname === '/findings') {
        return await invoke<T>('list_findings', { limit });
      }
      const eventsMatch = /^\/jobs\/([^/]+)\/events$/.exec(pathname);
      if (eventsMatch) {
        return await invoke<T>('list_job_events', {
          jobId: decodeURIComponent(eventsMatch[1]),
          limit,
          offset,
        });
      }
      const findingsMatch = /^\/jobs\/([^/]+)\/findings$/.exec(pathname);
      if (findingsMatch) {
        return await invoke<T>('list_job_findings', {
          jobId: decodeURIComponent(findingsMatch[1]),
          limit,
          offset,
        });
      }
      throw new Error(`Unsupported desktop API path: ${pathname}`);
    } catch (err) {
      throw normalizeIpcError(err);
    }
  }

  async uploadLog(file: File, format: LogFormat): Promise<UploadResponse> {
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      return await invoke<UploadResponse>('upload_log', bytes, {
        headers: {
          'x-cloudlog-format': format,
          'x-cloudlog-filename': encodeURIComponent(file.name),
        },
      });
    } catch (err) {
      throw normalizeIpcError(err);
    }
  }
}

export function createDefaultTransport(): ApiTransport {
  return isTauri() ? new TauriIpcTransport() : new BrowserFetchTransport();
}

export function createApiClient(transport: ApiTransport = createDefaultTransport()) {
  return {
    getDashboardSummary(): Promise<Summary> {
      return transport.getJson<Summary>('/dashboard/summary');
    },
    listJobs(limit = 100): Promise<PaginatedItems<Job>> {
      return transport.getJson<PaginatedItems<Job>>(`/jobs?limit=${limit}`);
    },
    listFindings(limit = 200): Promise<PaginatedItems<Finding>> {
      return transport.getJson<PaginatedItems<Finding>>(`/findings?limit=${limit}`);
    },
    listJobEvents(jobId: string, limit = 200): Promise<PaginatedItems<Event>> {
      return transport.getJson<PaginatedItems<Event>>(
        `/jobs/${encodeURIComponent(jobId)}/events?limit=${limit}`,
      );
    },
    listJobFindings(jobId: string, limit = 200): Promise<PaginatedItems<Finding>> {
      return transport.getJson<PaginatedItems<Finding>>(
        `/jobs/${encodeURIComponent(jobId)}/findings?limit=${limit}`,
      );
    },
    uploadLog(file: File, format: LogFormat): Promise<UploadResponse> {
      return transport.uploadLog(file, format);
    },
  };
}

export const apiClient = createApiClient();
