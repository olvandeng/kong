-- kong/plugins/ai-builtin-guardrails/filters/guard-request.lua
--
-- Input-phase filter. Runs after the shared `parse-request` filter has
-- canonicalised the LLM body into kong.ctx.shared.ai_request. We:
--
--   1. Skip entirely if guarding_mode = OUTPUT.
--   2. Compile (or fetch from cache) the policy.
--   3. Extract the text we are supposed to validate.
--   4. Run the validation engine.
--   5. Translate the Decision into a Kong action:
--        allow  →  no-op
--        block  →  kong.response.exit(status, body)
--        modify →  write the cleaned text back into ai_request and continue
 
local policy_lib  = require "kong.plugins.ai-builtin-guardrails.engine.policy"
local engine      = require "kong.plugins.ai-builtin-guardrails.engine.validation_engine"
local extractor   = require "kong.plugins.ai-builtin-guardrails.utils.extractor"
local log         = require "kong.plugins.ai-builtin-guardrails.utils.log"
 
 
local _M = {
  NAME = "guard-request",
  STAGE = "REQ_TRANSFORMATION",   -- runs in the access phase, after parsing
}
 
 
local function block(decision, conf)
  local body = {
    error = {
      message = decision.message
                or (conf.on_failure and conf.on_failure.message)
                or "Request blocked by guardrail policy",
    }
  }
  if conf.on_failure and conf.on_failure.reveal_violations then
    body.error.violations = decision.violations
  end
  return kong.response.exit(decision.status or 400, body)
end
 
 
function _M:run(conf)
  -- Honor guarding_mode.
  if conf.guarding_mode == "OUTPUT" then
    return true
  end
 
  -- Compile policy (cached after first request).
  local policy, err = policy_lib.compile(conf)
  if not policy then
    log.err("policy compilation failed: " .. tostring(err))
    return kong.response.exit(500, {
      error = { message = "guardrail misconfiguration" }
    })
  end
 
  -- Get the parsed AI request that the shared parse-request filter has
  -- placed in kong.ctx.shared.ai_request. We tolerate it being absent —
  -- in that case we have nothing to guard and simply pass through.
  local ai_request = kong.ctx.shared and kong.ctx.shared.ai_request
  if not ai_request then
    log.debug("no ai_request in ctx; skipping (non-AI request?)")
    return true
  end
 
  local text = extractor.extract_input(ai_request, conf.text_source)
  if text == "" then
    log.debug("empty extracted text; nothing to validate")
    return true
  end
 
  local decision = engine.run(policy, text, "input", {
    phase    = "input",
    messages = ai_request.messages,
  })
 
  -- Tag every request with what we did, so downstream plugins / log
  -- pipelines can act on it.
  if kong.ctx.shared then
    kong.ctx.shared.ai_builtin_guardrails = kong.ctx.shared.ai_builtin_guardrails or {}
    kong.ctx.shared.ai_builtin_guardrails.input = decision
  end
 
  if decision.action == "block" then
    log.violation(decision, { phase = "input" })
    return block(decision, conf)
  end
 
  if decision.action == "modify" and decision.text then
    log.info("redacting input text per guardrail policy")
    extractor.replace_input(ai_request, decision.text, conf.text_source)
    -- The shared request-transformer step downstream will re-serialise
    -- ai_request back into the upstream body; we do not need to touch
    -- the raw body ourselves.
    if #decision.violations > 0 then
      log.violation(decision, { phase = "input" })
    end
  end
 
  return true
end