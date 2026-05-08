-- kong/plugins/ai-builtin-guardrails/validators/deny_keywords.lua
--
-- Fast keyword-list deny check. Each keyword is matched as a case-insensitive
-- substring. This is the cheapest possible validator and is intended for
-- the user-facing equivalent of "block list" rules: brand names, project
-- codenames, names of internal systems, etc.
--
-- For more sophisticated detection (whole-word matching, stemming, fuzzy
-- spelling) prefer regex_match or topic_deny.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("deny_keywords")
 
 
function M:configure(cfg)
  local kws = self:cfg_get(cfg, "keywords", {}, "array")
  self.case_sensitive = self:cfg_get(cfg, "case_sensitive", false, "boolean")
  self.whole_word     = self:cfg_get(cfg, "whole_word", false, "boolean")
 
  self.keywords = {}
  for _, kw in ipairs(kws) do
    if kw ~= "" then
      self.keywords[#self.keywords + 1] = self.case_sensitive and kw or kw:lower()
    end
  end
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.keywords == 0 then return result.pass() end
 
  local hay = self.case_sensitive and text or text:lower()
  for _, kw in ipairs(self.keywords) do
    local found
    if self.whole_word then
      -- Surround with word boundaries. Lua patterns don't have \b, so we
      -- build a pattern with %f[%w_] (frontier) on each side.
      local pat = "%f[%w_]" .. kw:gsub("(%W)", "%%%1") .. "%f[^%w_]"
      found = hay:find(pat) ~= nil
    else
      found = hay:find(kw, 1, true) ~= nil  -- plain text find, no patterns
    end
    if found then
      return result.fail("matched deny keyword", {
        category = "deny_keywords",
        metadata = { keyword = kw },
      })
    end
  end
 
  return result.pass()
end