-- kong/plugins/ai-builtin-guardrails/validators/length.lua
--
-- Enforce min/max character or word length. Distinct from token_limit
-- because operators often want both: "drop empty messages, then check
-- token cap".
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("length")
 
 
function M:configure(cfg)
  self.min_chars = tonumber(self:cfg_get(cfg, "min_chars", 0, "number")) or 0
  self.max_chars = tonumber(self:cfg_get(cfg, "max_chars", 0, "number")) or 0
  self.min_words = tonumber(self:cfg_get(cfg, "min_words", 0, "number")) or 0
  self.max_words = tonumber(self:cfg_get(cfg, "max_words", 0, "number")) or 0
  return true
end
 
 
local function word_count(s)
  local n = 0
  for _ in s:gmatch("%S+") do n = n + 1 end
  return n
end
 
 
function M:validate(text, _ctx)
  local clen = #text
 
  if self.min_chars > 0 and clen < self.min_chars then
    return result.fail("text shorter than min_chars", {
      category = "length.min_chars",
      metadata = { chars = clen, min = self.min_chars },
    })
  end
  if self.max_chars > 0 and clen > self.max_chars then
    return result.fail("text longer than max_chars", {
      category = "length.max_chars",
      metadata = { chars = clen, max = self.max_chars },
    })
  end
 
  if self.min_words > 0 or self.max_words > 0 then
    local wc = word_count(text)
    if self.min_words > 0 and wc < self.min_words then
      return result.fail("text has fewer words than min_words", {
        category = "length.min_words",
        metadata = { words = wc, min = self.min_words },
      })
    end
    if self.max_words > 0 and wc > self.max_words then
      return result.fail("text has more words than max_words", {
        category = "length.max_words",
        metadata = { words = wc, max = self.max_words },
      })
    end
  end
 
  return result.pass()
end