-- kong/plugins/ai-builtin-guardrails/handler.lua
--
-- Same composition pattern as `ai-prompt-guard`:
--   1. Define an AIPlugin via the LLM plugin framework.
--   2. Register the shared `parse-request` filter so the OpenAI-format body
--      is canonicalised into kong.ctx.shared.ai_request before our filters
--      run.
--   3. Register our own input filter (`guard-request`).
--   4. Register our own output filter (`guard-response`) for OUTPUT/BOTH
--      modes.
--
-- PRIORITY rationale:
--   ai-prompt-decorator = 772
--   ai-prompt-guard     = 771
--   ai-builtin-guardrails = 770   <-- runs after the lighter regex guard,
--                                     before the actual proxy hop, so a
--                                     BLOCK here saves the upstream call.
--   ai-proxy            = 760
 
local ai_plugin_base = require "kong.llm.plugin.base"
 
local NAME     = "ai-builtin-guardrails"
local PRIORITY = 770
 
local AIPlugin = ai_plugin_base.define(NAME, PRIORITY)
 
-- Shared filter from kong/llm/plugin/shared-filters/parse-request.lua
-- Provides:
--   kong.ctx.shared.ai_request.messages   (table)
--   kong.ctx.shared.ai_request.prompt     (string, for completions API)
--   kong.ctx.shared.ai_request.route_type ("llm/v1/chat" | "llm/v1/completions")
AIPlugin:enable(AIPlugin.register_filter(
  require "kong.llm.plugin.shared-filters.parse-request"
))
 
-- Our input-side validator chain.
AIPlugin:enable(AIPlugin.register_filter(
  require "kong.plugins.ai-builtin-guardrails.filters.guard-request"
))
 
-- Our output-side validator chain. The filter is a no-op when
-- conf.guarding_mode == "INPUT".
AIPlugin:enable(AIPlugin.register_filter(
  require "kong.plugins.ai-builtin-guardrails.filters.guard-response"
))
 
return AIPlugin:as_kong_plugin()