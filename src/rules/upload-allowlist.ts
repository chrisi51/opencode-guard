// `uploadAllowlist` option: the HTTP upload destinations the `upload` rule does not ask about.
// An entry is an `http` or `https` URL whose path may hold wildcards (`*` within one path segment,
// `**` across segments); scheme, host and port are compared exactly, after both sides went through
// the URL parser (normalization, dot segments, lowercase host, default ports). A command is covered
// only when every upload target it names is a literal URL matching an entry: a target built at run
// time, an ambiguous word, another protocol, a redirect-following call or `wget` (which follows
// redirects by default) keep the confirmation. Nothing here compares URLs as substrings. What makes
// a call readable to the end — its option walk, its refusal of config files, proxies, DNS and
// template options — is `uploadCovered` in `shell.ts`.

/** Longest target word accepted (a sanity bound; a longer one keeps the confirmation). */
const MAX_URL_CHARS = 4096

/**
 * Is this whole word a determinate http(s) URL — one the allowlist may judge? The checks answer the
 * ways curl and the URL parser could disagree about what the word dials:
 * - only printable ASCII: no control characters, no space, no non-ASCII host (the parser would
 *   punycode it, curl sends the raw name — a divergence no entry could settle);
 * - no shell metacharacter and no curl globbing character (`$ \ ` { } ( ) < > | ; & * " '`): a word
 *   the shell would expand, split or substitute, or curl would glob into several transfers;
 * - brackets only as the IPv6 literal host, once, at the start of the authority;
 * - no dot segment (`/./`, `/../`) and none of its percent-encoded forms (`%2e`): the URL parser
 *   folds the encoded ones into the pathname while curl sends them literally, so the server would
 *   see a path no entry was written for;
 * - no percent-encoded character in the host: the parser decodes it (`a%69` reads as `ai`) while
 *   curl dials the literal name, so no entry could ever settle that difference;
 * - the standard parser accepts it (scheme, host, port, userinfo are its reading).
 * The query and the fragment do not change the destination and are kept; userinfo is kept too, the
 * host after it being what is compared.
 */
export function determinateURL(word: string): URL | undefined {
  if (!word || word.length > MAX_URL_CHARS) return undefined
  if (!/^https?:\/\//i.test(word)) return undefined
  if (/[^\x21-\x7e]/.test(word)) return undefined
  if (/[\\$`{}()<>|;&*"']/.test(word)) return undefined
  const rest = word.replace(/^https?:\/\//i, "").replace(/^(\[[^\]]*\])/, "")
  if (/[[\]]/.test(rest)) return undefined
  if (/%2e/i.test(word)) return undefined
  if (rest.split(/[/?#]/, 1)[0]!.includes("%")) return undefined // a `%` in the host: the parser decodes it, curl dials it literally
  if (/\/\.(?:\/|$)/.test(word) || /\/\.\.(?:\/|$)/.test(word)) return undefined
  try {
    return new URL(word)
  } catch {
    return undefined
  }
}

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
  // The parser folds a backslash into a slash — and collapses dot segments over it (`/a\..\b` becomes
  // `/b`) — while the entry says something else; a written-down destination keeps no such letter.
  if (entry.includes("\\")) return { ok: false, reason: "it contains a backslash" }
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
  // The command side refuses a percent-encoded host character (the parser decodes it, curl dials it
  // literally); an entry written that way would be silently re-interpreted into another destination.
  if (authority !== undefined && authority.includes("%")) return { ok: false, reason: "the host contains a percent-encoded character" }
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
