-- kong/plugins/ai-builtin-guardrails/validators/topic_deny.lua
--
-- Block requests on broad topics by matching keyword *groups*. A "topic"
-- triggers when at least N of its keywords appear in the text — this gives
-- us a coarse sense of relevance without requiring embeddings or an LLM
-- judge. For semantic-quality denial, use the third-party AI Semantic
-- Prompt Guard plugin alongside this one.
--
-- Example config:
--   topics:
--     financial_advice:
--       threshold: 2
--       keywords: [stock, invest, portfolio, retirement, IRA, 401k]
--     medical:
--       threshold: 2
--       keywords: [diagnose, prescription, dosage, symptom]
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("topic_deny")
 
 
function M:configure(cfg)
  -- topics is intentionally only populated via config_json (it's a nested
  -- structure with arrays). We tolerate either { topics = {...} } or the
  -- raw map for ergonomics.
  local topics = (cfg and cfg.topics) or cfg or {}
  self.topics = {}
 
  for name, def in pairs(topics) do
    if type(def) == "table" and def.keywords then
      local keywords_lower = {}
      for _, kw in ipairs(def.keywords) do
        keywords_lower[#keywords_lower + 1] = kw:lower()
      end
      self.topics[#self.topics + 1] = {
        name      = name,
        threshold = tonumber(def.threshold) or 1,
        keywords  = keywords_lower,
      }
    end
  end
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.topics == 0 then return result.pass() end
 
  local lower = text:lower()
  for _, topic in ipairs(self.topics) do
    local hits = 0
    local matched_kws = {}
    for _, kw in ipairs(topic.keywords) do
      if lower:find(kw, 1, true) then
        hits = hits + 1
        matched_kws[#matched_kws + 1] = kw
      end
    end
    if hits >= topic.threshold then
      return result.fail("text matches denied topic: " .. topic.name, {
        category = "topic." .. topic.name,
        metadata = {
          topic     = topic.name,
          hits      = hits,
          threshold = topic.threshold,
          keywords  = matched_kws,
        },
      })
    end
  end
 
  return result.pass()
end