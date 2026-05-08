-- kong/plugins/ai-builtin-guardrails/validators/invisible_chars.lua
--
-- Detect (and optionally strip) invisible characters that humans cannot see
-- but LLMs read, which are commonly abused for prompt injection. This is
-- inspired by the example deny_patterns in the AI Prompt Guard docs:
--   - Zero-width: U+200B–U+200D, U+FEFF
--   - Bidi controls: U+202A–U+202E
--   - Word-joiner & invisible-formatting: U+2060–U+206F
--   - Tag block (used in HiddenPrompts attacks): U+E0000–U+E007F
--
-- We carry the canonical regex here so users don't have to copy-paste
-- byte sequences into their config.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("invisible_chars")
 
 
-- ngx.re patterns matching the codepoint ranges above, expressed in UTF-8.
-- These are the same byte-class patterns documented for the
-- AI Prompt Guard plugin.
local CATEGORIES = {
  zero_width = [==[\xE2\x80[\x8B-\x8D]|\xEF\xBB\xBF]==],
  bidi       = [==[\xE2\x80[\xAA-\xAE]]==],
  word_joiner_format = [==[\xE2\x81[\xA0-\xAF]]==],
  tag_block  = [==[\xF3\xA0\x80[\xA0-\xBF]|\xF3\xA0\x81[\x80-\xBF]]==],
}
 
 
function M:configure(cfg)
  -- Default: enable everything.
  local cats = self:cfg_get(cfg, "categories", nil, "array")
  if not cats or #cats == 0 then
    cats = { "zero_width", "bidi", "word_joiner_format", "tag_block" }
  end
  self.patterns = {}
  for _, c in ipairs(cats) do
    if not CATEGORIES[c] then
      return false, "unknown invisible_chars category: " .. tostring(c)
    end
    self.patterns[#self.patterns + 1] = { name = c, pattern = CATEGORIES[c] }
  end
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.patterns == 0 then return result.pass() end
 
  local detected
  local cleaned = text
 
  for _, p in ipairs(self.patterns) do
    if ngx and ngx.re then
      local from = ngx.re.find(text, p.pattern, "jo")
      if from then
        detected = detected or {}
        detected[#detected + 1] = p.name
        -- Build a cleaned version for REDACT callers.
        cleaned = ngx.re.gsub(cleaned, p.pattern, "", "jo")
      end
    end
  end
 
  if not detected then return result.pass() end
 
  return result.fail("invisible characters detected", {
    category = "invisible_chars",
    text     = cleaned,
    metadata = { categories = detected },
  })
end