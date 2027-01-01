// SPDX-License-Identifier: AGPL-3.0-or-later

export interface Account {
  desktop?: boolean
  platform?: string
  bug_reports?: boolean
  name: string
  roles: string[]
  groups: string[]
  permissions: string[]
}

export interface Options {
  providers: { id: string; available: boolean }[]
  local: "all" | "break_glass_only"
  bootstrap_open: boolean
}

export interface Health {
  status: string
  ecosystems: Record<string, { state: string; age?: string; as_of?: string }>
}

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, detail: string, retry: string | null) {
    let message = detail || `Request failed (HTTP ${status}).`
    if (status === 429 && retry) {
      message += /^\d+$/.test(retry)
        ? ` Try again in ${retry} ${retry === "1" ? "second" : "seconds"}.`
        : ` Try again after ${retry}.`
    }
    super(message)
    this.status = status
  }
}

export function signInPath(path: string): string {
  return path === "/" || path.split("?")[0] === "/sign-in"
    ? "/sign-in"
    : "/sign-in?next=" + encodeURIComponent(path)
}

export function returnPath(value: string | null): string {
  if (!value?.startsWith("/") || /^\/[\\/]/.test(value) || /[\x00-\x1f\x7f]/.test(value) ||
      new TextEncoder().encode(value).length > 512) return "/"
  const url = new URL(value, "https://decant.invalid")
  if (url.pathname.startsWith("//") || url.pathname === "/sign-in") return "/"
  return url.pathname + url.search
}

export async function api<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal, headers?: Record<string, string>): Promise<T> {
  const response = await send(path, method, body, signal, headers)
  return response.status === 204 ? undefined as T : response.json()
}

export async function tagged<T>(path: string, signal?: AbortSignal): Promise<{ data: T; etag: string }> {
  const response = await send(path, "GET", undefined, signal)
  return { data: await response.json(), etag: response.headers.get("ETag") ?? "" }
}

async function send(path: string, method: string, body?: unknown, signal?: AbortSignal, headers?: Record<string, string>): Promise<Response> {
  const options: RequestInit = { method, mode: "same-origin", credentials: "same-origin", redirect: "error" }
  if (signal) options.signal = signal
  if (headers) options.headers = { ...headers }
  if (body instanceof Blob) {
    // WebKit can deliver an empty body for a disk-backed File on the Wails scheme.
    signal?.throwIfAborted()
    const bytes = await body.arrayBuffer()
    signal?.throwIfAborted()
    if (bytes.byteLength !== body.size) throw new Error("Could not read the selected file. Choose it again and retry.")
    options.body = bytes
  } else if (body !== undefined) {
    options.headers = { ...headers, "Content-Type": "application/json" }
    options.body = JSON.stringify(body)
  }
  const response = await fetch("/api/v1" + path, options)
  if (!response.ok) {
    const raw = await response.text()
    let detail = raw.trim()
    if (response.headers.get("Content-Type")?.includes("application/json")) {
      try {
        const data = JSON.parse(raw)
        detail = typeof data?.error === "string" ? data.error : ""
      } catch {
        detail = ""
      }
    }
    throw new ApiError(response.status, detail, response.headers.get("Retry-After"))
  }
  return response
}
