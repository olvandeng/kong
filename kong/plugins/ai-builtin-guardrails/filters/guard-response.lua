-- kong/plugins/ai-builtin-guardrails/filters/guard-response.lua
--
-- Output-phase filter. Runs after AI Proxy has received the LLM response
-- and the shared `parse-response` filter has placed the decoded body in
-- kong.ctx.shared.ai_response. We:
--
--   1. Skip entirely if guarding_mode = INPUT.
--   2. Extract the assistant text from the response.
--   3. Run the validation engine in "output" phase.
--   4. Translate the Decision into a Kong action:
--        allow  →  no-op
--        block  →  rewrite the response body to the failure payload
--        modify →  rewrite the assistant content to the redacted version
--
-- Streaming responses are a special case. A complete streaming guard
-- would buffer chunks and validate as they arrive; for v1 we honor a
-- conservative policy: when the response is a streaming SSE body, we
-- skip output validation and emit a debug log. Operators who need
-- streaming-safe output guarding should set
-- ai-proxy `response_streaming = "deny"` on the same route.
 
local policy_lib = require "kong.plugins.ai-builtin-guardrails.engine.policy"
local engine     = require "kong.plugins.ai-builtin-guardrails.engine.validation_engine"
local extractor  = require "kong.plugins.ai-builtin-guardrails.utils.extractor"
local log        = require "kong.plugins.ai-builtin-guardrails.utils.log"
local cjson_safe = require "cjson.safe"
 
 
local _M = {
  NAME = "guard-response",
  STAGE = "RES_TRANSFORMATION",
}
 
 
-- Build a synthetic OpenAI-shaped error chat completion. We do this rather
-- than overwriting with a plain JSON error so that SDKs (LangChain, etc.)
-- handle the rejection gracefully — a 200 with a "[blocked]" assistant
-- message is much friendlier to streaming clients than a 4xx mid-flight.
local function build_blocked_completion(message, decision, conf)
  local payload = {
    object  = "chat.completion",
    model   = "guardrail",
    choices = {
      {
        index = 0,
        message = { role = "assistant", content = "[" .. (message or "blocked") .. "]" },
        finish_reason = "content_filter",
      }
    },
    -- Match the AI Proxy's emitted `kong.guardrails` field for parity
    -- with the third-party plugins.
    kong = {
      guardrails = {
        action     = decision.action,
        violations = conf.on_failure and conf.on_failure.reveal_violations
                       and decision.violations or nil,
      }
    }
  }
  return payload
end
 
 
function _M:run(conf)
  if conf.guarding_mode == "INPUT" then
    return true
  end
 
  local policy, err = policy_lib.compile(conf)
  if not policy then
    log.err("policy compilation failed: " .. tostring(err))
    -- Don't kill an in-flight response over a config error — fail open
    -- with a warning. This matches Kong's general philosophy for response
    -- transformations.
    return true
  end
 
  local ai_response = kong.ctx.shared and kong.ctx.shared.ai_response
  if not ai_response then
    log.debug("no ai_response in ctx; skipping (non-AI response?)")
    return true
  end
 
  -- Streaming bail-out. ai-proxy sets `streaming = true` on the response
  -- ctx when it has yielded chunks already. We log + skip rather than
  -- corrupting the stream.
  if kong.ctx.shared and kong.ctx.shared.ai_response_streaming then
    log.warn("output guarding skipped: streaming response (use input-mode " ..
             "validators or set ai-proxy.response_streaming=deny to enable)")
    return true
  end
 
  local text = extractor.extract_output(ai_response)
  if text == "" then
    log.debug("empty extracted output text; nothing to validate")
    return true
  end
 
  local decision = engine.run(policy, text, "output", { phase = "output" })
 
  if kong.ctx.shared then
    kong.ctx.shared.ai_builtin_guardrails = kong.ctx.shared.ai_builtin_guardrails or {}
    kong.ctx.shared.ai_builtin_guardrails.output = decision
  end
 
  if decision.action == "allow" then
    return true
  end
 
  if decision.action == "block" then
    log.violation(decision, { phase = "output" })
    local payload = build_blocked_completion(
      (conf.on_failure and conf.on_failure.message) or decision.message,
      decision, conf)
    -- We mutate the parsed response in place; the shared response-emit
    -- filter will serialise it back to the client.
    kong.ctx.shared.ai_response = payload
    -- Also rewrite the raw response body buffer for clients that read
    -- it directly.
    local body = cjson_safe.encode(payload)
    if body then
      kong.response.set_header("Content-Length", tostring(#body))
      kong.response.set_raw_body(body)
    end
    return true
  end
 
  -- modify: write the redacted text back into the response.
  if decision.action == "modify" and decision.text then
    log.info("redacting output text per guardrail policy")
    if ai_response.choices and ai_response.choices[1] then
      local choice = ai_response.choices[1]
      if choice.message then
        choice.message.content = decision.text
      elseif choice.text then
        choice.text = decision.text
      end
    end
    local body = cjson_safe.encode(ai_response)
    if body then
      kong.response.set_header("Content-Length", tostring(#body))
      kong.response.set_raw_body(body)
    end
    if #decision.violations > 0 then
      log.violation(decision, { phase = "output" })
    end
  end
 
  return true
end