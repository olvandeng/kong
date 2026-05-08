-- kong/plugins/ai-builtin-guardrails/validators/regex_match.lua
--
-- PCRE-based allow/deny list, mirroring the semantics of `ai-prompt-guard`:
--   * If allow_patterns is non-empty, the text must match at least one.
--   * If deny_patterns matches, the text is rejected (deny wins).
--
-- Patterns are compiled once at configure() time with ngx.re.find for speed.
-- We use ngx.re.find rather than ngx.re.match because we don't need
-- captures and find() is ~10x faster on large bodies.
--
-- This validator is the workhorse for catch-all blocking. Many higher-level
-- validators (prompt_injection, secrets) are thin wrappers that ship with
-- a curated default pattern list.
 
local Base = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("regex_match")
 
 
function M:configure(cfg)
  self.allow = {}
  self.deny  = {}
 
  local allow_patterns = self:cfg_get(cfg, "allow_patterns", {}, "array")
  local deny_patterns  = self:cfg_get(cfg, "deny_patterns",  {}, "array")
 
  -- ngx.re flags: "jo" → JIT compile + cache. Safe under OpenResty;
  -- harmless when running unit tests with a stub `ngx`.
  local function compile(list, target)
    for _, pat in ipairs(list) do
      -- Validate that the pattern compiles by doing a dry find.
      if ngx and ngx.re then
        local _, err = ngx.re.find("", pat, "jo")
        if err and not err:match("not match") then
          return nil, "invalid pattern: " .. tostring(pat) .. ": " .. err
        end
      end
      target[#target + 1] = pat
    end
    return true
  end
 
  local ok, err = compile(allow_patterns, self.allow)
  if not ok then return false, err end
  ok, err = compile(deny_patterns, self.deny)
  if not ok then return false, err end
 
  return true
end
 
 
-- ngx.re.find returns nil when no match; we treat that as "not found".
local function any_match(text, patterns)
  if not ngx or not ngx.re then
    -- Pure-Lua fallback for unit tests outside OpenResty.
    for _, pat in ipairs(patterns) do
      if string.find(text, pat) then
        return pat
      end
    end
    return nil
  end
  for _, pat in ipairs(patterns) do
    local from = ngx.re.find(text, pat, "jo")
    if from then return pat end
  end
  return nil
end
 
 
function M:validate(text, _ctx)
  -- Deny wins over allow, matching ai-prompt-guard behaviour.
  local matched_deny = any_match(text, self.deny)
  if matched_deny then
    return result.fail("matched deny pattern", {
      category = "regex.deny",
      metadata = { pattern = matched_deny },
    })
  end
 
  if #self.allow > 0 then
    local matched_allow = any_match(text, self.allow)
    if not matched_allow then
      return result.fail("did not match any allow pattern", {
        category = "regex.allow_required",
      })
    end
  end
 
  return result.pass()
end