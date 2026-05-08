-- kong/plugins/ai-builtin-guardrails/validators/token_limit.lua
--
-- Enforce upper bounds on token counts. Two limits are supported:
--   max_input_tokens  : applied to text in the INPUT phase
--   max_output_tokens : applied to text in the OUTPUT phase
--
-- The token estimator is a deliberately cheap heuristic — it is NOT a
-- BPE tokenizer. We approximate using a hybrid of "1 token ≈ 4 characters"
-- and word counting, which is accurate to within ~10% for English on
-- cl100k_base. For exact accounting, operators should rely on the
-- token-count signal that AI Proxy emits in `kong.ctx.shared.ai_request`
-- after upstream completion, but this plugin is gated *before* the upstream
-- call, so we trade precision for not having to load tokenizer data.
 
local Base       = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result     = require "kong.plugins.ai-builtin-guardrails.engine.result"
local token_count = require "kong.plugins.ai-builtin-guardrails.utils.token_count"
 
local M = Base:extend("token_limit")
 
 
function M:configure(cfg)
  self.max_input_tokens  = tonumber(self:cfg_get(cfg, "max_input_tokens",  0, "number")) or 0
  self.max_output_tokens = tonumber(self:cfg_get(cfg, "max_output_tokens", 0, "number")) or 0
  if self.max_input_tokens < 0 or self.max_output_tokens < 0 then
    return false, "token limits must be >= 0"
  end
  return true
end
 
 
function M:validate(text, ctx)
  local phase = (ctx and ctx.phase) or "input"
  local limit = phase == "output" and self.max_output_tokens or self.max_input_tokens
 
  if limit <= 0 then return result.pass() end
 
  local estimated = token_count.estimate(text)
  if estimated > limit then
    return result.fail(
      ("token count %d exceeds limit %d"):format(estimated, limit),
      {
        category = "token_limit." .. phase,
        metadata = { tokens = estimated, limit = limit },
      })
  end
 
  return result.pass()
end