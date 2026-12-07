import type { UnprotectedExcept } from "../config.ts"
import type { RelaxationOf, RelaxRequest } from "../scopes.ts"
import type { GuardContext, Logger, PromptEvent } from "../types.ts"

// Unprotected agent (`unprotectedAgent` option): no rules, no decision model, no redaction, except the
// placeholder rule (it protects the real secret from being overwritten, not from access). Only on the USER's choice: the session
// agent is recorded when the prompt is sent (the TUI calls `switchAgent` before sending). A switch made mid-turn
// by the model (server API) leaves the session protected until the next prompt. A child session (subagent) launched
// while the session that launched it was unprotected inherits that state, for its own agent only (another agent's
// request on it, such as the title agent's, stays protected), and only as long as that session stays unprotected (a
// chain of subagents included): the checks of a subagent of a session the user freed would send to the decision model the very content
// the choice kept from it. `unprotectedExcept` keeps sub-agents or automation runs protected instead: an automation's
// prompt (to its own child session or to an existing session) and the tool calls of its Code Mode script.

export interface UnprotectedDeps {
  readonly agent?: string
  readonly askAs: "ask" | "deny"
  readonly log: Logger
  /** What stays protected instead of inheriting the state (`unprotectedExcept`). */
  readonly except?: readonly UnprotectedExcept[]
}

/** What a `prompt` hook is told: the message identifier and metadata say whether an automation sends it. */
export type PromptOrigin = Pick<PromptEvent, "sessionID" | "messageID" | "metadata">

export interface UnprotectedGate {
  /**
   * True for the unprotected agent, if it was the session agent at the last prompt, or for the own agent of a child
   * session that inherited the state (while its parent keeps it). `messageID`: that of the call, for an automation's.
   */
  isUnprotected(sessionID: string | undefined, agent: string | undefined, request?: RelaxRequest, messageID?: string): Promise<boolean>
  /** Session agent at the time of this prompt (recorded); shared between `prompt` hooks. */
  notePrompt(event: PromptOrigin): Promise<boolean>
}

/**
 * An automation's run, as OpenCode v2.4 names it: its messages `msg_aut_…` (a prompt, the tool calls of a Code Mode
 * script), its child sessions `ses_aut_…`, and the `automation` metadata of its prompts. Only OpenCode or its server API
 * sets them: forged, they protect more under `automations`, but under `subagents` alone a marked child inherits like a run.
 */
const fromAutomation = (event: Partial<PromptOrigin>) =>
  event.messageID?.startsWith("msg_aut_") === true || event.sessionID?.startsWith("ses_aut_") === true || event.metadata?.automation !== undefined

/** Everything is protected (option absent, unattended mode, or agent unavailable at startup). */
export const PROTECTED: UnprotectedGate = {
  isUnprotected: async () => false,
  notePrompt: async () => false,
}

/** Maximum recorded sessions: beyond that, the oldest are forgotten (and thus protected). */
const MAX_SESSIONS = 1000

const DESCRIPTION = "Build without the guard plugin: no confirmation, no decision model, no secret redaction"

export async function registerUnprotected(ctx: GuardContext, deps: UnprotectedDeps): Promise<UnprotectedGate> {
  const id = deps.agent
  if (!id) return PROTECTED
  if (deps.askAs === "deny") {
    deps.log.warn(`unattended mode (askAs: deny): unprotected agent "${id}" ignored, every agent is protected`)
    return PROTECTED
  }

  // Agent created if it does not exist yet (our transforms run before configuration): `build` permissions.
  await ctx.agent.transform((editor) => {
    if (editor.get(id)) return
    const build = editor.get("build")
    editor.update(id, (agent) => {
      agent.mode = "primary"
      agent.description = DESCRIPTION
      if (build) agent.permissions = structuredClone(build.permissions)
    })
  })

  /**
   * Session → its state at its last prompt: `true`, unprotected by its own agent (primary mode checked); for a child
   * session (subagent) launched while its parent was unprotected, that parent and the child's own agent, the state being
   * the parent's for as long as it lasts; `false`, protected.
   */
  type Recorded = true | { readonly parent: string; readonly agent: string } | false
  const promptAgents = new Map<string, Recorded>()
  const pending = new Map<string, Promise<boolean>>()
  const except = new Set(deps.except ?? [])

  /** Unprotected now: by its own agent at its last prompt, or through each parent up to such a session. A parent forgotten or being read again: protected. */
  function unprotectedNow(sessionID: string): boolean {
    const seen = new Set<string>()
    for (let current: string | undefined = sessionID; current !== undefined && !seen.has(current); ) {
      seen.add(current)
      const recorded = promptAgents.get(current)
      if (recorded === true) return true
      if (!recorded) return false
      current = recorded.parent
    }
    return false
  }

  function remember(sessionID: string, record: Recorded) {
    if (promptAgents.size >= MAX_SESSIONS) promptAgents.delete(promptAgents.keys().next().value!)
    promptAgents.set(sessionID, record)
  }

  async function lookup(sessionID: string, automation: boolean): Promise<boolean> {
    try {
      promptAgents.delete(sessionID)
      // An automation's prompt kept protected: the session too, until the next prompt (no session read).
      if (automation && except.has("automations")) {
        remember(sessionID, false)
        return false
      }
      const session = await ctx.session.get({ sessionID })
      // Mode checked once per prompt (not on every tool call or WebSocket frame).
      let record: Recorded = session?.agent === id && (await isPrimary())
      // Child session (subagent): unprotected only if its parent is at this prompt (a parent never recorded, forgotten
      // or whose lookup failed leaves it protected). Its own agent is kept: another agent's request on it stays protected.
      const inherits = !except.has(automation ? "automations" : "subagents")
      if (!record && inherits && session?.parentID && session.agent !== undefined && unprotectedNow(session.parentID))
        record = { parent: session.parentID, agent: session.agent }
      remember(sessionID, record)
      return record !== false
    } catch (error) {
      promptAgents.delete(sessionID)
      deps.log.error("unprotected agent: session lookup failed, session kept protected", error)
      return false
    }
  }

  /** Actual agent mode: a project redefining it as `all`/`subagent` (launchable by the model) makes it protected. */
  async function isPrimary(): Promise<boolean> {
    try {
      const result = await ctx.agent.get({ agentID: id!, location: { directory: ctx.location.directory } })
      return result?.data?.mode === "primary"
    } catch {
      return false
    }
  }

  const gate: UnprotectedGate = {
    async isUnprotected(sessionID, agent, _request, messageID) {
      // A call of an automation's Code Mode script, made in the session that created it under its current agent.
      if (except.has("automations") && fromAutomation({ messageID })) return false
      const recorded = sessionID === undefined ? undefined : promptAgents.get(sessionID)
      if (!recorded) return false
      if (recorded === true) return agent === id
      // Inherited: the subagent's own agent (not another agent's request on its session, such as a title), while its parent stays
      // unprotected (back to protected at the parent's next prompt, even for a subagent still running).
      return agent === recorded.agent && unprotectedNow(recorded.parent)
    },
    notePrompt(event) {
      const { sessionID, messageID } = event
      const automation = fromAutomation(event)
      // Without a message identifier (OpenCode v2.0.29 always provides it): read specific to this prompt, never shared
      // with another prompt in the session.
      if (!messageID) return lookup(sessionID, automation)
      // Multiple `prompt` hooks (recording, redaction): a single session read per message.
      const key = `${sessionID}\u0000${messageID}`
      let result = pending.get(key)
      if (!result) {
        result = lookup(sessionID, automation)
        pending.set(key, result)
        void result.finally(() => setTimeout(() => pending.delete(key), 5_000).unref?.())
      }
      return result
    },
  }

  // Registered independently of `redactPrompt`: without it, the agent would never be unprotected (and without reporting it).
  await ctx.session.hook("prompt", async (event) => {
    try {
      if (!(await gate.notePrompt(event))) return
      const how = promptAgents.get(event.sessionID) === true ? `selected by the user` : `inherited from the parent session`
      deps.log.debug(`prompt: unprotected agent "${id}" ${how}`)
    } catch (error) {
      deps.log.error("internal error in session.prompt (unprotected agent)", error)
    }
  })
  const kept = except.size ? `; kept protected: ${[...except].join(", ")}` : ""
  deps.log.info(`unprotected agent: "${id}" — no checks and no secret redaction once selected by the user (ignored in unattended mode)${kept}`)
  return gate
}

/** `unprotectedAgent`, or an `agents` section with `"guard": "off"` for this very request. */
export function withAgentSections(gate: UnprotectedGate, relaxation: RelaxationOf): UnprotectedGate {
  return {
    async isUnprotected(sessionID, agent, request, messageID) {
      return (await gate.isUnprotected(sessionID, agent, request, messageID)) || relaxation(sessionID, agent, request)?.guardOff === true
    },
    async notePrompt(event) {
      return (await gate.notePrompt(event)) || relaxation(event.sessionID, undefined)?.guardOff === true
    },
  }
}
