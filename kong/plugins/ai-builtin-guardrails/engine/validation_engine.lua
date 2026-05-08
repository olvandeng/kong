-- kong/plugins/ai-builtin-guardrails/engine/validation_engine.lua
--
-- The validation engine is the dispatcher invoked by both filters
-- (input and output). Given a compiled Policy and the text to evaluate,
-- it walks the rule list in order and returns a Decision.
--
-- Behaviour summary
-- =================
--   on_fail = BLOCK   →  decision.action = "block"; if stop_on_first_block,
--                        the chain halts, else we continue to record other
--                        violations but the final action remains "block".
--   on_fail = REDACT  →  validator must return result.text (the rewritten
--                        version). The new text replaces the working text
--                        for subsequent validators. action becomes "modify"
--                        unless a later BLOCK overrides it.
--   on_fail = FLAG    →  violation is appended to decision.violations,
--                        text and action are unchanged.
--
-- The engine is intentionally side-effect free w.r.t. Kong PDK: it neither
-- reads nor writes kong.ctx, kong.log, or kong.response. The filter wrapping
-- it is responsible for those concerns. This makes the engine trivially
-- unit-testable in plain Busted (see spec/02-validators_spec.lua).
 
local result_lib = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
 
local _M = {}
 
 
-- Append a violation to the decision.
local function record(decision, rule, vresult)
  decision.violations[#decision.violations + 1] = {
    validator = rule.name,
    on_fail   = rule.on_fail,
    category  = vresult.category,
    message   = vresult.message,
    metadata  = vresult.metadata,
  }
end
 
 
-- Run the policy on `text` for the given phase.
--
-- Inputs:
--   policy : compiled engine.policy table
--   text   : the string to validate (caller has already extracted it)
--   phase  : "input" | "output"
--   ctx    : freeform map passed to each validator (e.g. { messages = ... })
--
-- Returns a Decision. Never throws; on internal error the rule is treated
-- as a BLOCK with status 500.
function _M.run(policy, text, phase, ctx)
  ctx = ctx or {}
  local decision = result_lib.new_decision("allow")
  local working_text = text or ""
 
  local rules = policy:rules_for(phase)
  if #rules == 0 then
    return decision  -- pass-through
  end
 
  for _, rule in ipairs(rules) do
 
    -- Defensive: validators should not throw, but if they do we don't want
    -- a single bad rule to take down the gateway.
    local ok, vresult = pcall(rule.instance.validate, rule.instance,
                              working_text, ctx)
    if not ok then
      decision.action = "block"
      decision.status = 500
      decision.message = "guardrail validator '" .. rule.name ..
                         "' threw an error"
      record(decision, rule, result_lib.fail(tostring(vresult)))
      return decision
    end
 
    if vresult.ok then
      -- A "passing" validator may still rewrite text (REDACT case).
      if vresult.text and vresult.text ~= working_text then
        working_text = vresult.text
        decision.text = working_text
        if decision.action == "allow" then
          decision.action = "modify"
        end
      end
    else
      -- Validator reported a violation. Decide what to do with it.
      record(decision, rule, vresult)
 
      if rule.on_fail == "BLOCK" then
        decision.action = "block"
        decision.status = (policy.on_failure and policy.on_failure.status_code)
                          or 400
        decision.message = (policy.on_failure and policy.on_failure.message)
                           or "Request blocked by guardrail policy"
        if policy.stop_on_first_block then
          return decision
        end
 
      elseif rule.on_fail == "REDACT" then
        if vresult.text then
          working_text = vresult.text
          decision.text = working_text
          if decision.action == "allow" then
            decision.action = "modify"
          end
        end
        -- If the validator failed to provide a rewritten text we can't
        -- meaningfully redact; we degrade to FLAG behaviour.
 
      elseif rule.on_fail == "FLAG" then
        -- Nothing further. Already recorded.
      end
    end
  end
 
  return decision
end
 
 
return _M