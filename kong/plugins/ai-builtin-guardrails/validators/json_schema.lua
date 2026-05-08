-- kong/plugins/ai-builtin-guardrails/validators/json_schema.lua
--
-- Validate that a model response is well-formed JSON and (optionally)
-- conforms to a coarse shape. Most useful in OUTPUT phase when the model
-- is supposed to emit structured data and a malformed or shape-violating
-- response should be blocked rather than passed through to the caller.
--
-- We deliberately do NOT pull in a full JSON-Schema (Draft 7) library;
-- that would add a heavy dependency. Instead we support a minimal subset
-- that covers >90% of practical contracts:
--
--   shape:
--     type: object | array | string | number | boolean
--     required: [list of required keys at the top level]
--     properties:
--       <key>:
--         type: object | array | string | number | boolean
--
-- Operators who need full JSON Schema validation can plug in
-- `lua-resty-jit-uuid`-style libraries via a custom validator file.
 
local Base       = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result     = require "kong.plugins.ai-builtin-guardrails.engine.result"
local cjson_safe = require "cjson.safe"
 
local M = Base:extend("json_schema")
 
 
function M:configure(cfg)
  self.must_parse = self:cfg_get(cfg, "must_parse", true, "boolean")
  self.shape      = cfg and cfg.shape or nil
  return true
end
 
 
local function lua_type_for(t)
  if t == "object" then return "table" end
  if t == "array"  then return "table" end
  return t
end
 
 
-- Walk the parsed value against the shape. Returns ok, err.
local function check_shape(value, shape)
  if not shape then return true end
 
  -- Top-level type
  if shape.type then
    local expected = lua_type_for(shape.type)
    if type(value) ~= expected then
      return false, "expected top-level type " .. shape.type
    end
    -- table-vs-array distinction
    if shape.type == "array" then
      if type(value) ~= "table" or (next(value) and not value[1]) then
        return false, "expected array, got object"
      end
    end
    if shape.type == "object" then
      if type(value) ~= "table" then return false, "expected object" end
    end
  end
 
  -- Required keys
  if shape.required and type(value) == "table" then
    for _, k in ipairs(shape.required) do
      if value[k] == nil then
        return false, "missing required key: " .. k
      end
    end
  end
 
  -- Per-property type
  if shape.properties and type(value) == "table" then
    for k, sub in pairs(shape.properties) do
      if value[k] ~= nil and sub.type then
        if type(value[k]) ~= lua_type_for(sub.type) then
          return false, "key '" .. k .. "' has wrong type"
        end
      end
    end
  end
 
  return true
end
 
 
function M:validate(text, _ctx)
  if not self.must_parse and not self.shape then
    return result.pass()
  end
 
  local decoded, err = cjson_safe.decode(text)
  if not decoded then
    if self.must_parse then
      return result.fail("response is not valid JSON: " .. tostring(err), {
        category = "json_schema.parse",
      })
    end
    return result.pass()
  end
 
  local ok, serr = check_shape(decoded, self.shape)
  if not ok then
    return result.fail("JSON schema violation: " .. tostring(serr), {
      category = "json_schema.shape",
      metadata = { error = serr },
    })
  end
 
  return result.pass()
end