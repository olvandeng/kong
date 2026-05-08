-- kong/plugins/ai-builtin-guardrails/validators/toxicity_lite.lua
--
-- A *lightweight*, weighted-keyword toxicity scorer. This is NOT a
-- replacement for ML-based toxicity APIs (Perspective, OpenAI Moderation,
-- Lakera) — those should be used when high recall matters. The job of this
-- validator is to catch obvious slurs and grossly toxic content cheaply,
-- so they can be blocked without the latency of an external moderation
-- call.
--
-- The score is the sum of weights of distinct matched keywords; it is
-- compared against a threshold (default 1.0). The config exposes both
-- threshold and the keyword/weight list for full customization.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("toxicity_lite")
 
 
-- We deliberately do NOT ship a list of slurs in the source. Operators
-- must provide their own list for their cultural/legal context. The
-- validator no-ops when the list is empty, which keeps the test suite
-- portable across CI environments.
function M:configure(cfg)
  self.threshold = tonumber(self:cfg_get(cfg, "threshold", 1, "number")) or 1
  self.terms = {}
  for _, entry in ipairs(cfg.terms or {}) do
    -- Each entry: { word = "...", weight = number }
    if type(entry) == "table" and entry.word then
      self.terms[#self.terms + 1] = {
        word   = entry.word:lower(),
        weight = tonumber(entry.weight) or 1,
      }
    end
  end
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.terms == 0 then return result.pass() end
 
  local lower = text:lower()
  local score = 0
  local matched = {}
 
  for _, t in ipairs(self.terms) do
    if lower:find(t.word, 1, true) then
      score = score + t.weight
      matched[#matched + 1] = t.word
    end
  end
 
  if score >= self.threshold then
    return result.fail("toxicity score above threshold", {
      category = "toxicity",
      metadata = {
        score     = score,
        threshold = self.threshold,
        matched   = matched,
      },
    })
  end
 
  return result.pass()
end