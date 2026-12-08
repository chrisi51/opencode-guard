// `uploadAllowlist` option: the HTTP upload destinations the `upload` rule does not ask about.
// An entry is an `http` or `https` URL whose path may hold wildcards (`*` within one path segment,
// `**` across segments); scheme, host and port are compared exactly, after both sides went through
// the URL parser (normalization, dot segments, lowercase host, default ports). A command is covered
// only when every upload target it names is a literal URL matching an entry: a target built at run
// time, an ambiguous word, another protocol, a redirect-following call or `wget` (which follows
// redirects by default) keep the confirmation. Nothing here compares URLs as substrings.

/** Longest entry accepted (bounds the compiled path pattern). */
const MAX_ENTRY_CHARS = 2000

/** One compiled `uploadAllowlist` entry. */
export interface UploadTarget {
  /** The entry as written, trimmed: for the log and the settings, never for matching. */
  readonly source: string
  /** Scheme without the colon, lowercase (`http`, `https`). */
  readonly scheme: string
  /** Hostname, lowercase, IPv6 in brackets (what `URL.hostname` gives). */
  readonly host: string
  /** Port as `URL.port`: empty for the scheme's default, so a default port matches either way. */
  readonly port: string
  /** The entry's path, anchored, wildcards compiled; case-sensitive, as a path is. */
  readonly path: RegExp
}

export type UploadEntryParse = { readonly ok: true; readonly target: UploadTarget } | { readonly ok: false; readonly reason: string }

/** Escape one literal character of a path pattern (the wildcards are handled by the caller). */
const literal = (char: string) => char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")

/** The entry's path as an anchored pattern: `**` spans segments, `*` stays within one. */
function pathPattern(path: string): string {
  let pattern = "^"
  for (let i = 0; i < path.length; i++) {
    if (path[i] === "*" && path[i + 1] === "*") {
      pattern += ".*"
      i++
    } else if (path[i] === "*") pattern += "[^/]*"
    else pattern += literal(path[i]!)
  }
  return `${pattern}$`
}

/** The entry as written up to its first path character (what follows the authority). */
function authorityOf(entry: string): string | undefined {
  const start = entry.indexOf("://")
  if (start < 0) return undefined
  const rest = entry.slice(start + 3)
  const end = rest.search(/[/\\?#]/)
  return end < 0 ? rest : rest.slice(0, end)
}

/**
 * One `uploadAllowlist` entry: an `http` or `https` URL without credentials, query or fragment,
 * wildcards only in its path. The reason never quotes the entry (an entry may name a private host).
 */
export function parseUploadEntry(value: unknown): UploadEntryParse {
  if (typeof value !== "string") return { ok: false, reason: "a URL string is expected" }
  const entry = value.trim()
  if (!entry) return { ok: false, reason: "empty" }
  if (entry.length > MAX_ENTRY_CHARS) return { ok: false, reason: `longer than ${MAX_ENTRY_CHARS} characters` }
  if (/\s/.test(entry)) return { ok: false, reason: "it contains whitespace" }
  let url: URL
  try {
    url = new URL(entry)
  } catch {
    return { ok: false, reason: "it is not a valid URL" }
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return { ok: false, reason: "only http and https are accepted" }
  if (url.username || url.password) return { ok: false, reason: "credentials in the URL are not accepted" }
  if (url.search || url.hash) return { ok: false, reason: "a query or fragment is not accepted: only the destination counts" }
  const authority = authorityOf(entry)
  if (authority !== undefined && authority.includes("*")) return { ok: false, reason: "wildcards are accepted in the path only, not in the host or port" }
  return { ok: true, target: { source: entry, scheme: url.protocol.slice(0, -1), host: url.hostname, port: url.port, path: new RegExp(pathPattern(url.pathname)) } }
}

/** Compile validated entries (the ones `parseUploadEntry` accepted); an entry refused here is dropped. */
export function compileUploadTargets(entries: readonly string[]): readonly UploadTarget[] {
  const targets: UploadTarget[] = []
  for (const entry of entries) {
    const parsed = parseUploadEntry(entry)
    if (parsed.ok) targets.push(parsed.target)
  }
  return targets
}

/**
 * Does this parsed URL name one of the compiled entries' destinations? Compared component by
 * component (scheme, host, port, path); the URL's query and fragment do not change the destination
 * and are not compared.
 */
export function uploadTargetMatches(target: UploadTarget, url: URL): boolean {
  return url.protocol === `${target.scheme}:` && url.hostname === target.host && url.port === target.port && target.path.test(url.pathname)
}

/** Does any compiled entry cover this parsed URL? */
export function uploadTargetCovered(targets: readonly UploadTarget[], url: URL): boolean {
  return targets.some((target) => uploadTargetMatches(target, url))
}
