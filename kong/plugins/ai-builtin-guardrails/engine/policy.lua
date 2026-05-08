-- kong/plugins/ai-builtin-guardrails/engine/policy.lua
--
-- A "policy" is the compiled-once form of `config.rules`. Compilation is
-- expensive (regex compilation, keyword index building, JSON decoding of
-- per-rule config), so we cache by plugin instance using kong.cache when
-- available, falling back to a per-worker LRU.
 
local validators_registry = require "kong.plugins.ai-builtin-guardrails.validators"
local cjson_safe          = require "cjson.safe"
 
local _M = {}
_M.__index = _M
 
 
-- A lightweight per-worker cache. Keyed by a stable hash of the rules table.
-- We cannot hold validator instances across reconfigurations, so we tie the
-- cache key to the *encoded* config. If kong.cache is unavailable (e.g. unit
-- tests), this still works.
local cache = setmetatable({}, { __mode = "v" })  -- weak values
 
 
local function stable_key(rules)
  -- We rely on cjson_safe encoding being deterministic enough for
  -- equal input tables. For absolute safety in production we could plug
  -- in pl.tablex.deepcopy + canonicalisation, but cjson is sufficient
  -- because Kong passes us already-validated tables in stable order.
  return cjson_safe.encode(rules) or tostring(rules)
end
 
 
-- Decode either `config` (string→string map) or `config_json` (raw JSON
-- string) into a single Lua table the validator can consume.
local function decode_rule_config(rule)
  -- Prefer config_json when present; it allows arrays and numbers.
  if rule.config_json and rule.config_json ~= "" then
    local decoded, err = cjson_safe.decode(rule.config_json)
    if err then
      return nil, "invalid config_json for validator '" ..
                  tostring(rule.validator) .. "': " .. err
    end
    return decoded
  end
  -- Fall back to the flat map. Strings only here; validators that need
  -- numbers / arrays must use config_json.
  return rule.config or {}
end
 
 
-- Compile a single rule. Returns { validator_instance, on_fail, phase, name }.
local function compile_rule(rule)
  local factory = validators_registry.get(rule.validator)
  if not factory then
    return nil, "unknown validator '" .. tostring(rule.validator) ..
                "'; registered: " .. table.concat(validators_registry.names(), ", ")
  end
 
  local cfg, err = decode_rule_config(rule)
  if err then return nil, err end
 
  local instance, cerr = factory.new()
  if not instance then return nil, "failed to construct validator: " .. tostring(cerr) end
 
  local ok, configure_err = instance:configure(cfg)
  if not ok then
    return nil, "validator '" .. rule.validator ..
                "' configure failed: " .. tostring(configure_err)
  end
 
  return {
    name      = rule.validator,
    on_fail   = rule.on_fail or "BLOCK",
    phase     = rule.phase or "BOTH",
    instance  = instance,
  }
end
 
 
-- Public: build (or fetch from cache) a Policy from a Kong config.
-- Returns the policy, or nil + error string if any rule fails to compile.
function _M.compile(conf)
  local rules = (conf and conf.rules) or {}
  local key = stable_key(rules)
 
  local cached = cache[key]
  if cached then return cached end
 
  local compiled = setmetatable({
    rules               = {},
    on_failure          = conf.on_failure,
    text_source         = conf.text_source,
    stop_on_first_block = conf.stop_on_first_block ~= false,
    defaults            = conf.defaults or {},
  }, _M)
 
  for i, rule in ipairs(rules) do
    local cr, err = compile_rule(rule)
    if not cr then
      return nil, ("rule[%d]: %s"):format(i, err)
    end
    compiled.rules[i] = cr
  end
 
  cache[key] = compiled
  return compiled
end
 
 
-- Filter rules to those applicable in a given phase: "input" or "output".
function _M:rules_for(phase)
  local out = {}
  for _, r in ipairs(self.rules) do
    if r.phase == "BOTH"
       or (phase == "input"  and r.phase == "INPUT")
       or (phase == "output" and r.phase == "OUTPUT")
    then
      out[#out + 1] = r
    end
  end
  return out
end
 
 
return _M