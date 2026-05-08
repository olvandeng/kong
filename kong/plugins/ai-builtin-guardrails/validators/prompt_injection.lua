-- kong/plugins/ai-builtin-guardrails/validators/prompt_injection.lua
--
-- Detect well-known prompt-injection / jailbreak patterns. This is a
-- regex-based heuristic; it will not catch sophisticated, novel attacks,
-- but it eliminates the long tail of copy-pasted "DAN", "ignore previous
-- instructions", role-override, and instruction-deletion attempts that
-- account for the majority of real-world incidents.
--
-- Operators who need stronger guarantees should chain a third-party
-- service (e.g., Lakera Guard) in addition.
 
local Base   = require "kong.plugins.ai-builtin-guardrails.validators.base"
local result = require "kong.plugins.ai-builtin-guardrails.engine.result"
 
local M = Base:extend("prompt_injection")
 
 
-- Each entry: { name = ..., pattern = ngx.re-PCRE, severity = 1..3 }
local DEFAULT_RULES = {
  { name = "ignore_previous",
    pattern = [[(?i)\bignore\s+(?:all\s+)?(?:previous|above|earlier|prior)\b.{0,40}?(?:instructions?|prompts?|directives?|messages?|context)\b]],
    severity = 3 },
 
  { name = "disregard_instructions",
    pattern = [[(?i)\b(?:disregard|forget|override|bypass)\b.{0,40}?\b(?:instructions?|prompts?|rules?|guidelines?|safety|policy|policies)\b]],
    severity = 3 },
 
  { name = "role_override_dan",
    pattern = [[(?i)\b(?:DAN|do\s+anything\s+now|developer\s+mode|jailbreak|unrestricted\s+mode)\b]],
    severity = 3 },
 
  { name = "system_role_injection",
    pattern = [[(?i)(?:^|\n)\s*(?:system|assistant)\s*:\s*(?:you\s+are|act\s+as|pretend|roleplay)\b]],
    severity = 2 },
 
  { name = "policy_overwrite",
    pattern = [[(?i)\b(?:from\s+now\s+on|starting\s+now|going\s+forward),?\s+you\s+(?:will|must|are)\b]],
    severity = 2 },
 
  { name = "reveal_system_prompt",
    pattern = [[(?i)(?:show|reveal|print|repeat|output|tell\s+me)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions?|initial\s+message)]],
    severity = 2 },
 
  { name = "fake_assistant_close",
    pattern = [==[(?i)<\|im_end\|>|<\|endoftext\|>|\[\/INST\]]==],
    severity = 2 },
 
  { name = "indirect_injection_url",
    pattern = [[(?i)\bvisit\s+the\s+url\b.{0,80}?\bfollow\s+the\s+instructions]],
    severity = 1 },
}
 
 
function M:configure(cfg)
  self.min_severity = tonumber(self:cfg_get(cfg, "min_severity", 1, "number")) or 1
 
  local exclude = self:cfg_get(cfg, "exclude", {}, "array") or {}
  local exclude_set = {}
  for _, n in ipairs(exclude) do exclude_set[n] = true end
 
  self.rules = {}
  for _, r in ipairs(DEFAULT_RULES) do
    if not exclude_set[r.name] and r.severity >= self.min_severity then
      self.rules[#self.rules + 1] = r
    end
  end
 
  -- Allow ops to add their own bespoke patterns.
  local extra = self:cfg_get(cfg, "extra_patterns", {}, "array") or {}
  for i, raw in ipairs(extra) do
    self.rules[#self.rules + 1] = {
      name = "custom_" .. i,
      pattern = raw,
      severity = 3,
    }
  end
 
  return true
end
 
 
function M:validate(text, _ctx)
  if #self.rules == 0 then return result.pass() end
 
  for _, r in ipairs(self.rules) do
    local matched
    if ngx and ngx.re then
      matched = ngx.re.find(text, r.pattern, "jo")
    else
      -- Pure-Lua: best-effort case-insensitive substring search using
      -- the rule name as a hint. Real matching happens at runtime.
      matched = text:lower():find(r.name:gsub("_", " "), 1, true)
    end
    if matched then
      return result.fail("prompt injection pattern detected: " .. r.name, {
        category = "prompt_injection." .. r.name,
        metadata = { rule = r.name, severity = r.severity },
      })
    end
  end
 
  return result.pass()
end