-- kong/plugins/ai-builtin-guardrails/validators/base.lua
--
-- Abstract base for every validator. It exists primarily to give us:
--   1. A clear contract `configure(cfg)` + `validate(text, ctx)`.
--   2. A common place to add cross-cutting helpers (config typing,
--      sane defaults).
--   3. A trivial `:new()` constructor so validators don't all have to
--      hand-roll the same metatable boilerplate.
--
-- A concrete validator typically looks like:
--
--   local Base = require "kong.plugins.ai-builtin-guardrails.validators.base"
--   local M = Base:extend("regex_match")
--   function M:configure(cfg) ... return true end
--   function M:validate(text, ctx) ... end
--   return M
 
local _M = {}
_M.__index = _M
 
 
-- Create a subclass. The returned table is a constructor; instances are
-- created via :new(). Each subclass should define :configure and :validate.
function _M:extend(name)
  local sub = setmetatable({}, { __index = _M })
  sub.NAME = name
  sub.__index = sub
  function sub.new()
    local instance = setmetatable({}, sub)
    return instance
  end
  return sub
end
 
 
-- Default no-op configure. Subclasses should override.
function _M:configure(_cfg)
  return true
end
 
 
-- Default validate: always passes. Subclasses MUST override.
function _M:validate(_text, _ctx)
  return { ok = true }
end
 
 
-- Helper: read a value out of `cfg` with a default. Handles the schema's
-- two transport formats (flat string map and decoded JSON):
--   * string flat map values arrive as strings; coerce on demand.
--   * config_json values arrive as native types.
function _M:cfg_get(cfg, key, default, kind)
  local v = cfg and cfg[key]
  if v == nil then return default end
  if kind == "number" and type(v) == "string" then
    return tonumber(v) or default
  end
  if kind == "boolean" and type(v) == "string" then
    return v == "true" or v == "1" or v == "yes"
  end
  if kind == "array" and type(v) == "string" then
    -- Comma-separated fallback for the flat map. e.g. "email,phone"
    local out = {}
    for token in v:gmatch("[^,%s]+") do out[#out + 1] = token end
    return out
  end
  return v
end