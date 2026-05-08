-- kong/plugins/ai-builtin-guardrails/utils/token_count.lua
--
-- Approximate token counter. Used by `validators/token_limit.lua` so we can
-- BLOCK requests *before* they reach the upstream LLM. Real BPE tokenizers
-- require carrying ~1MB of vocabulary data per encoding family, which is
-- overkill for a guardrail check that only needs to distinguish "100 tokens"
-- from "5000 tokens".
--
-- Heuristic: average across English / code / mixed:
--   * Each contiguous run of non-whitespace characters costs at least 1 token
--   * Long runs are charged 1 token per ~4 characters (cl100k average)
-- This estimator is within ~10–15% of tiktoken on typical chat payloads,
-- which is more than sufficient for "is this within 4k or way over?" gating.
 
local _M = {}
 
-- Cheap and reasonably stable estimator.
function _M.estimate(text)
  if not text or text == "" then return 0 end
 
  -- Count "words" as runs of non-space characters.
  local words = 0
  local extra = 0
  for token in text:gmatch("%S+") do
    words = words + 1
    -- Charge an extra token for every 4 chars beyond the first 4.
    local n = #token
    if n > 4 then
      extra = extra + math.floor((n - 4) / 4 + 0.5)
    end
  end
 
  -- Newlines often map to a token each.
  local newlines = 0
  for _ in text:gmatch("\n") do newlines = newlines + 1 end
 
  return words + extra + newlines
end
 
 
return _M