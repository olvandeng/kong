-- kong/plugins/ai-builtin-guardrails/engine/result.lua
--
-- Tiny value types shared between validators, the engine, and filters.
-- Kept in one file to make the contract obvious at a glance.
 
local _M = {}
 
 
-- ValidationResult: returned by a single validator's `validate()` call.
--
-- `ok`           : true  → text passes, the chain continues unchanged
--                  false → text violates this rule
-- `text`         : optional; when set, replaces the input text passed to
--                  the next validator (used by REDACT validators)
-- `metadata`     : freeform, included in violation reports
-- `category`     : optional short string used for telemetry (e.g. "pii.email")
-- `message`      : human-readable reason for the failure
function _M.new_result(ok, opts)
  opts = opts or {}
  return {
    ok        = ok,
    text      = opts.text,
    metadata  = opts.metadata,
    category  = opts.category,
    message   = opts.message,
  }
end
 
 
-- Convenience constructors keep validator code clean.
function _M.pass()
  return { ok = true }
end
 
 
function _M.pass_with_redaction(new_text, opts)
  opts = opts or {}
  return {
    ok       = true,        -- text was redacted, but the rule is satisfied
    text     = new_text,
    metadata = opts.metadata,
    category = opts.category,
  }
end
 
 
function _M.fail(message, opts)
  opts = opts or {}
  return {
    ok       = false,
    message  = message or "validation failed",
    metadata = opts.metadata,
    category = opts.category,
    text     = opts.text,
  }
end
 
 
-- Decision: what the engine returns to the filter after running every rule.
--
-- `action`     : "allow" | "block" | "modify"
-- `status`     : HTTP status to use when blocking
-- `message`    : body for the block response
-- `text`       : possibly-mutated text (when action = "modify")
-- `violations` : list of { validator, category, message, on_fail, ... }
function _M.new_decision(action)
  return {
    action     = action or "allow",
    status     = 200,
    message    = nil,
    text       = nil,
    violations = {},
  }
end
 
 
return _M
