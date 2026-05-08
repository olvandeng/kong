-- kong/plugins/ai-builtin-guardrails/utils/log.lua
--
-- Thin wrapper around kong.log so the plugin's logs are consistently
-- prefixed and structured. Falls back to print() for unit tests where
-- kong.log isn't available.
 
local _M = {}
local PREFIX = "[ai-builtin-guardrails] "
 
 
local function fallback(level, msg)
  -- Only used in unit tests.
  if level == "err" then
    io.stderr:write(PREFIX .. msg .. "\n")
  else
    io.write(PREFIX .. msg .. "\n")
  end
end
 
 
local function emit(level, msg, extras)
  if extras then msg = msg .. " " .. tostring(extras) end
  if kong and kong.log then
    kong.log[level](PREFIX .. msg)
  else
    fallback(level, msg)
  end
end
 
 
function _M.debug(msg, extras) emit("debug", msg, extras) end
function _M.info(msg, extras)  emit("info",  msg, extras) end
function _M.warn(msg, extras)  emit("warn",  msg, extras) end
function _M.err(msg, extras)   emit("err",   msg, extras) end
 
 
-- Emit a structured violation log entry suitable for downstream analytics
-- (e.g. via the `prometheus` plugin or `http-log`).
function _M.violation(decision, ctx)
  local msg = ("guardrail %s: %d violation(s) phase=%s"):format(
    decision.action, #decision.violations, (ctx and ctx.phase) or "?")
  if kong and kong.log then
    kong.log.set_serialize_value("guardrails.action", decision.action)
    kong.log.set_serialize_value("guardrails.violations", decision.violations)
    kong.log.warn(PREFIX .. msg)
  else
    fallback("warn", msg)
  end
end