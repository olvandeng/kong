-- kong/plugins/ai-builtin-guardrails/validators/init.lua
--
-- Registry of every validator that ships with the plugin.
--
-- To add a new validator:
--   1. Drop a file in this directory that returns a Base:extend()-derived
--      table.
--   2. Add it to the `BUILTIN` map below.
--   3. Add a unit test in spec/02-validators_spec.lua.
--
-- We keep this map static (rather than dir-walking) for two reasons:
--   * Predictable load order — important for tests.
--   * No I/O at require-time, so this module is safe to call from init phases.
 
local BUILTIN = {
  regex_match      = "kong.plugins.ai-builtin-guardrails.validators.regex_match",
  deny_keywords    = "kong.plugins.ai-builtin-guardrails.validators.deny_keywords",
  pii              = "kong.plugins.ai-builtin-guardrails.validators.pii",
  secrets          = "kong.plugins.ai-builtin-guardrails.validators.secrets",
  token_limit      = "kong.plugins.ai-builtin-guardrails.validators.token_limit",
  length           = "kong.plugins.ai-builtin-guardrails.validators.length",
  prompt_injection = "kong.plugins.ai-builtin-guardrails.validators.prompt_injection",
  topic_deny       = "kong.plugins.ai-builtin-guardrails.validators.topic_deny",
  url_allow        = "kong.plugins.ai-builtin-guardrails.validators.url_allow",
  invisible_chars  = "kong.plugins.ai-builtin-guardrails.validators.invisible_chars",
  toxicity_lite    = "kong.plugins.ai-builtin-guardrails.validators.toxicity_lite",
  json_schema      = "kong.plugins.ai-builtin-guardrails.validators.json_schema",
}
 
 
local _M = {}
 
-- Resolve a validator factory by name. Lazy-loads the module on first use.
local resolved = {}
function _M.get(name)
  if resolved[name] then return resolved[name] end
  local mod_path = BUILTIN[name]
  if not mod_path then return nil end
  local ok, mod = pcall(require, mod_path)
  if not ok then return nil, mod end
  resolved[name] = mod
  return mod
end
 
 
function _M.names()
  local out = {}
  for k in pairs(BUILTIN) do out[#out + 1] = k end
  table.sort(out)
  return out
end
 
 
-- Test hook: register an extra validator at runtime. Used by integration
-- specs to inject mock validators without touching the file tree.
function _M.register(name, factory)
  BUILTIN[name] = "__inline__"
  resolved[name] = factory
end
 
 
-- Test hook: clear runtime registrations.
function _M.reset()
  for k in pairs(resolved) do
    if BUILTIN[k] == "__inline__" then
      BUILTIN[k] = nil
    end
    resolved[k] = nil
  end
end